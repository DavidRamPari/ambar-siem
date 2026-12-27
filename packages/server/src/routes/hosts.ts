/**
 * Hosts (S14, ARCHITECTURE §8.3, §9), behind the dashboard session (and CSRF for changes):
 *
 * - `GET /api/hosts`: every host Centinela knows, added by an analyst or seen sending,
 *   with its sources, last signal, lag, events of the last 24 hours and status.
 * - `GET /api/hosts/:name/unread`: what it sent that nobody could read, with some of the lines
 *   (S59, §8.24).
 * - `PATCH /api/hosts/:name` `{ silentAfterSeconds?, note? }`: state how long the host may
 *   stay quiet (null: it comes and goes and is never silent) or a note.
 * - `POST /api/hosts` `{ name, system, sources, channels?, paths?, serverUrl }`: add a host. It
 *   is declared, gets an ingest token scoped to that exact name and to those sources, and
 *   the answer carries the Fluent Bit configuration with the token's secret, shown once. With
 *   HTTPS_CA_FILE it carries that certificate too, without which Fluent Bit trusts nobody (S43).
 *   With `again`, the tokens made for it before and never used are revoked (S54).
 * - `DELETE /api/hosts/:name`: take out a host that was added and never sent anything (S54).
 * - `POST /api/hosts/:name/retire`: one that did, and is not going to any more (S67). Its keys
 *   are revoked, nobody is told that it is silent, and what it sent stays. The answer says what
 *   else could still send in its name.
 *
 * Hosts are wall-clock state (when a machine last sent), so these routes read the clock;
 * detection never does.
 */
import {
  AUTHORITY_FILE,
  MAX_TOKEN_LABEL_LENGTH,
  hostCreateBodySchema,
  hostNameParamsSchema,
  hostPatchBodySchema,
  type HostCreated,
  type HostList,
  type HostRetired,
  type HostSummary,
  type IngestToken,
  type StillAllowed,
  type UnreadLines,
} from '@centinela/shared';
import { Router } from 'express';
import type { PoolClient } from 'pg';
import { recordAudit } from '../auth/audit.js';
import { authOf, originOf } from '../auth/guard.js';
import { MAX_ACTIVE_TOKENS, createToken, revokeOwn, revokeUnused } from '../auth/ingest-tokens.js';
import { allow } from '../auth/roles.js';
import {
  addHost,
  forgetHost,
  getHost,
  listHosts,
  retireHost,
  stillAllowed,
  updateHost,
} from '../db/hosts.js';
import { withTransaction } from '../db/sql.js';
import { unreadOf } from '../db/unread-lines.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { takeOutDevice } from './devices.js';
import { readAuthority, type Authority } from '../security/authority.js';
import {
  ShipperConfigError,
  fluentBitConfig,
  parseServerUrl,
  type ServerTarget,
} from '../shippers/fluent-bit.js';

/** Who did something, for the audit log. */
interface Who {
  actor: string;
  origin: ReturnType<typeof originOf>;
}

/** The label of a host's token: the host's name, cut to the label's maximum length. */
export function hostTokenLabel(name: string): string {
  const label = `host ${name}`;
  return label.length <= MAX_TOKEN_LABEL_LENGTH
    ? label
    : `${label.slice(0, MAX_TOKEN_LABEL_LENGTH - 1)}…`;
}

/**
 * The hosts a host's token may send for: its own name and no other, lower-cased as token
 * scopes are (S14-R08). The scope applies to the host each event names, so the name an
 * analyst adds must be the one the machine writes: a Windows computer in a domain writes
 * its full name (`pc-07.corp.example`) in every event, and a token for `pc-07` refuses
 * them. A wider scope (`pc-07.*`) let one host's token write for another host whose name
 * extends it (`web` for `web.dmz`).
 */
export function hostTokenScope(name: string): string[] {
  return [name.replace(/[A-Z]+/g, (run) => run.toLowerCase())];
}

/** For the audit log: the label of a key, or what else it is. */
const nameOfAllowed = ({ by, label }: StillAllowed): string => label ?? by;

function checkedServerUrl(text: string): ServerTarget {
  try {
    return parseServerUrl(text);
  } catch (err) {
    if (!(err instanceof ShipperConfigError)) throw err;
    throw new HttpError(400, 'Invalid body', [{ path: 'serverUrl', message: err.message }]);
  }
}

export function createHostsRouter({
  pool,
  config: { httpsCaFile },
  logger,
  unread,
}: AppDeps): Router {
  const router = Router();

  /** The authority that a host needs to send to `target`, or null when it knows it already. */
  async function authorityFor(target: ServerTarget): Promise<Authority | null> {
    if (httpsCaFile === null || !target.tls) return null;
    try {
      return await readAuthority(httpsCaFile);
    } catch (err) {
      logger.error({ err, path: httpsCaFile }, 'the certificate of HTTPS_CA_FILE cannot be read');
      throw new HttpError(503, 'The certificate that the hosts need cannot be read', [
        { path: 'authority', message: 'see the log of the server, and HTTPS_CA_FILE' },
      ]);
    }
  }

  router.get('/hosts', allow('viewer'), async (_req, res) => {
    const response: HostList = { items: await listHosts(pool, new Date()) };
    res.json(response);
  });

  router.get('/hosts/:name/unread', allow('viewer'), async (req, res) => {
    const { name } = validate(hostNameParamsSchema, req.params, 'path');
    // With what came a moment ago, which waits some seconds to be written.
    await unread?.flush();
    const response: UnreadLines = { items: await unreadOf(pool, name) };
    res.json(response);
  });

  router.patch('/hosts/:name', allow('admin'), async (req, res) => {
    const { name } = validate(hostNameParamsSchema, req.params, 'path');
    const body = validate(hostPatchBodySchema, req.body, 'body');
    const actor = authOf(res).session.account.username;
    const now = new Date();
    const host = await withTransaction(pool, async (client): Promise<HostSummary | undefined> => {
      // Only a host Centinela knows can be changed: a PATCH does not add hosts.
      if ((await getHost(client, name, now)) === undefined) return undefined;
      await updateHost(client, name, body);
      await recordAudit(client, {
        actor,
        action: 'host.update',
        target: name,
        origin: originOf(req, res),
        details: {
          ...(body.silentAfterSeconds === undefined
            ? {}
            : { silentAfterSeconds: body.silentAfterSeconds }),
          ...(body.note === undefined ? {} : { note: body.note }),
        },
      });
      return getHost(client, name, now);
    });
    if (host === undefined) throw new HttpError(404, 'Host not found');
    res.json(host);
  });

  /**
   * The keys of a host, with their rows in the audit log: the ones that were made for it and that
   * it never used, or every one that is only its own.
   */
  async function revokeKeysOf(
    client: PoolClient,
    name: string,
    by: Who,
    which: 'unused' | 'own',
  ): Promise<IngestToken[]> {
    const revoked: IngestToken[] = [];
    for (const host of hostTokenScope(name)) {
      const those = { host, revokedBy: by.actor };
      revoked.push(
        ...(which === 'own'
          ? await revokeOwn(client, those)
          : await revokeUnused(client, { ...those, label: hostTokenLabel(name) })),
      );
    }
    for (const { id, label, prefix } of revoked) {
      await recordAudit(client, {
        ...by,
        action: 'token.revoke',
        target: id,
        details: { label, prefix },
      });
    }
    return revoked;
  }

  router.delete('/hosts/:name', allow('admin'), async (req, res) => {
    const { name } = validate(hostNameParamsSchema, req.params, 'path');
    const by = { actor: authOf(res).session.account.username, origin: originOf(req, res) };
    await withTransaction(pool, async (client) => {
      if (!(await forgetHost(client, name))) {
        if ((await getHost(client, name, new Date())) === undefined) {
          throw new HttpError(404, 'Host not found');
        }
        // What a machine sent stays with it, so that it is known who it was.
        throw new HttpError(409, 'It has sent something, so it stays');
      }
      await recordAudit(client, { ...by, action: 'host.delete', target: name });
      await revokeKeysOf(client, name, by, 'unused');
      // One that sends syslog is in the list of the collector, and goes from there too (S65).
      await takeOutDevice(client, name, by);
    });
    res.status(204).end();
  });

  router.post('/hosts/:name/retire', allow('admin'), async (req, res) => {
    const { name } = validate(hostNameParamsSchema, req.params, 'path');
    const by = { actor: authOf(res).session.account.username, origin: originOf(req, res) };
    const now = new Date();
    const response = await withTransaction(pool, async (client): Promise<HostRetired> => {
      const found = await getHost(client, name, now);
      if (found === undefined) throw new HttpError(404, 'Host not found');
      if (found.lastSeenAt === null) {
        throw new HttpError(409, 'It has never sent anything, so it can be taken out');
      }
      const revoked = await revokeKeysOf(client, name, by, 'own');
      await takeOutDevice(client, name, by);
      const others = await stillAllowed(client, name);
      // Asked again of one that is retired already, it is still of when it was.
      if (found.status !== 'retired') {
        await retireHost(client, name, { by: by.actor, at: now });
        await recordAudit(client, {
          ...by,
          action: 'host.retire',
          target: name,
          details: {
            revoked: revoked.length,
            ...(others.length === 0 ? {} : { stillAllowed: others.map(nameOfAllowed) }),
          },
        });
      }
      const host = await getHost(client, name, now);
      if (host === undefined) throw new Error('a retired host is not there');
      return { host, revoked: revoked.length, stillAllowed: others };
    });
    res.json(response);
  });

  router.post('/hosts', allow('admin'), async (req, res) => {
    const body = validate(hostCreateBodySchema, req.body, 'body');
    // Checked before anything is stored, so a bad address leaves no token behind.
    const authority = await authorityFor(checkedServerUrl(body.serverUrl));
    const actor = authOf(res).session.account.username;
    const origin = originOf(req, res);
    const now = new Date();
    const result = await withTransaction(pool, async (client) => {
      const label = hostTokenLabel(body.name);
      const hosts = hostTokenScope(body.name);
      if (body.again === true) await revokeKeysOf(client, body.name, { actor, origin }, 'unused');
      const created = await createToken(client, {
        label,
        createdBy: actor,
        sources: body.sources,
        hosts,
      });
      // A refused token commits nothing: the host is declared only with its token.
      if (!created.ok) return created;
      await addHost(client, body.name, now);
      await recordAudit(client, {
        actor,
        action: 'host.create',
        target: body.name,
        origin,
        details: {
          system: body.system,
          sources: body.sources,
          ...(body.channels === undefined ? {} : { channels: body.channels }),
          ...(body.paths === undefined ? {} : { paths: body.paths }),
          token: created.token.id,
        },
      });
      await recordAudit(client, {
        actor,
        action: 'token.create',
        target: created.token.id,
        origin,
        details: { label, prefix: created.token.prefix, sources: body.sources, hosts },
      });
      const config = fluentBitConfig({
        system: body.system,
        sources: body.sources,
        channels: body.channels,
        paths: body.paths,
        host: body.name,
        serverUrl: body.serverUrl,
        token: created.secret,
        ownAuthority: authority !== null,
      });
      const host = await getHost(client, body.name, now);
      if (host === undefined) throw new Error('a declared host is missing from the hosts');
      return { ...created, config, host };
    });
    if (!result.ok) {
      throw new HttpError(409, `At most ${MAX_ACTIVE_TOKENS} active tokens; revoke one first`);
    }
    const response: HostCreated = {
      host: result.host,
      token: result.token,
      secret: result.secret,
      config: result.config,
      authority: authority && { filename: AUTHORITY_FILE, ...authority },
    };
    res.status(201).json(response);
  });

  return router;
}
