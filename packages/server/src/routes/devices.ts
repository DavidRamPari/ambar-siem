/**
 * The devices that send syslog (S65, ARCHITECTURE §8.25, §9). Behind the dashboard session:
 *
 * - `GET /api/devices`: every one, and whether the collector of the installation is there.
 * - `POST /api/devices` `{ name, address, kind, timezone }`: from now on the collector takes
 *   messages from that address, as that host. It is declared, so its page waits for it.
 * - `PATCH /api/devices/:name` `{ address?, kind?, timezone? }`: it sends from another address,
 *   or is something else than what somebody said.
 * - `DELETE /api/devices/:name`: no more messages are taken from it. What it sent stays, and
 *   nobody is told that it is silent: unless it sends in another way too, it is retired (S67).
 *
 * And for the collector, with `SYSLOG_TOKEN`:
 *
 * - `POST /api/collector/devices` `{ refused, unheard? }`: who else sent something and which devices
 *   it cannot listen to, and it is answered from whom to take messages and what they are. It asks
 *   every few seconds, which is also how the dashboard knows that it works.
 */
import {
  MAX_DEVICES,
  collectorReportBodySchema,
  deviceCreateBodySchema,
  devicePatchBodySchema,
  hostNameParamsSchema,
  type CollectorDevices,
  type Device,
  type DeviceList,
} from '@centinela/shared';
import express, { Router } from 'express';
import type { PoolClient } from 'pg';
import { recordAudit } from '../auth/audit.js';
import { authOf, originOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { addDevice, changeDevice, listDevices, removeDevice } from '../db/devices.js';
import { expectHost, forgetHost, retireHost, sendsOtherwise } from '../db/hosts.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { requireBearer } from '../security/bearer.js';
import { safeEqual } from '../security/compare.js';
import { createWindowCounter } from '../security/rate-limit.js';

const addressTaken = (by: string) =>
  new HttpError(409, `${by} sends from this address`, [{ path: 'address', message: 'is taken' }]);

/** Takes a device out of the list of the collector, and writes down who did. */
export async function takeOutDevice(
  client: PoolClient,
  name: string,
  by: { actor: string; origin: ReturnType<typeof originOf> },
): Promise<Device | undefined> {
  const device = await removeDevice(client, name);
  if (device === undefined) return undefined;
  const { address, kind } = device;
  await recordAudit(client, {
    ...by,
    action: 'device.delete',
    target: device.name,
    details: { address, kind },
  });
  return device;
}

export function createDevicesRouter({ pool, config, collector }: AppDeps): Router {
  const router = Router();

  router.get('/devices', allow('viewer'), async (_req, res) => {
    const items = await listDevices(pool);
    const { refused, unheard, ...state } = collector.state();
    const response: DeviceList = {
      items,
      collector: {
        ...state,
        port: config.syslog.port,
        // One that was added since it asked is somebody already.
        refused: refused.filter(({ address }) => !items.some((one) => one.address === address)),
        unheard: unheard.filter((name) => items.some((one) => one.name === name)),
      },
    };
    res.json(response);
  });

  router.post('/devices', allow('admin'), async (req, res) => {
    const body = validate(deviceCreateBodySchema, req.body, 'body');
    const actor = authOf(res).session.account.username;
    const device = await withTransaction(pool, async (client): Promise<Device> => {
      const added = await addDevice(client, { ...body, createdBy: actor });
      if (!added.ok) {
        switch (added.reason) {
          case 'too-many':
            throw new HttpError(409, `At most ${MAX_DEVICES} devices; take one out first`);
          case 'name-taken':
            throw new HttpError(409, 'There is a device with this name', [
              { path: 'name', message: 'is taken' },
            ]);
          case 'address-taken':
            throw addressTaken(added.by);
        }
      }
      await expectHost(client, added.device.name, new Date());
      const { name, address, kind, timezone } = added.device;
      await recordAudit(client, {
        actor,
        action: 'device.create',
        target: name,
        origin: originOf(req, res),
        details: { address, kind, timezone },
      });
      return added.device;
    });
    res.status(201).json(device);
  });

  router.patch('/devices/:name', allow('admin'), async (req, res) => {
    const { name } = validate(hostNameParamsSchema, req.params, 'path');
    const body = validate(devicePatchBodySchema, req.body, 'body');
    const device = await withTransaction(pool, async (client): Promise<Device> => {
      const changed = await changeDevice(client, name, body);
      if (!changed.ok) {
        if (changed.reason === 'unknown') throw new HttpError(404, 'Device not found');
        throw addressTaken(changed.by);
      }
      await recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'device.update',
        target: changed.device.name,
        origin: originOf(req, res),
        details: { ...body },
      });
      return changed.device;
    });
    res.json(device);
  });

  router.delete('/devices/:name', allow('admin'), async (req, res) => {
    const { name } = validate(hostNameParamsSchema, req.params, 'path');
    const by = { actor: authOf(res).session.account.username, origin: originOf(req, res) };
    await withTransaction(pool, async (client) => {
      const device = await takeOutDevice(client, name, by);
      if (device === undefined) throw new HttpError(404, 'Device not found');
      // One that never sent anything leaves no host behind. The others stay with what they sent,
      // and from now on nobody expects anything of them, but for one that has Fluent Bit too.
      if (await forgetHost(client, device.name)) return;
      const now = new Date();
      if (await sendsOtherwise(client, device.name, now)) return;
      await retireHost(client, device.name, { by: by.actor, at: now });
      await recordAudit(client, { ...by, action: 'host.retire', target: device.name });
    });
    res.status(204).end();
  });

  return router;
}

/** Some addresses with their time. */
const REPORT_LIMIT = '16kb';

/** For the collector, which has no session: mount it before the guard. */
export function createCollectorRouter({ pool, config, collector }: AppDeps): Router {
  const { token } = config.syslog;
  const router = Router();
  router.post(
    '/collector/devices',
    requireBearer({
      realm: 'centinela-collector',
      verify: (presented) =>
        Promise.resolve(token !== null && safeEqual(presented, token) ? true : null),
      failures: createWindowCounter(config.rateLimits.auth),
    }),
    express.json({ limit: REPORT_LIMIT }),
    async (req, res) => {
      collector.heard(validate(collectorReportBodySchema, req.body, 'body'));
      const response: CollectorDevices = {
        items: (await listDevices(pool)).map(({ name, address, kind, timezone }) => ({
          name,
          address,
          kind,
          timezone,
        })),
      };
      res.json(response);
    },
  );
  return router;
}
