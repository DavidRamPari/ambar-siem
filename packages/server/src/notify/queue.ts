/**
 * What waits to be told (S34, ARCHITECTURE §7.4). A notice is written in the transaction that
 * writes what it is about, an alert or an entry of a case, so there is never one without the
 * other. It only says what to tell and to whom: what the message says is read when it goes out.
 */
import {
  DEFAULT_TENANT_ID,
  destinationRulesSchema,
  type Alert,
  type CaseAction,
  type DestinationRules,
} from '@centinela/shared';
import type { PoolClient } from 'pg';
import { inWorkingHours, whenTold } from './time.js';

interface Notice {
  destination_id: string;
  subject_id: string;
  subject: 'alert' | 'case';
  held: boolean;
}

/** The destinations that are on, with what each one is told. */
async function listeners(client: PoolClient): Promise<{ id: string; rules: DestinationRules }[]> {
  const { rows } = await client.query<{ id: string; rules: unknown }>(
    'SELECT id, rules FROM destinations WHERE tenant_id = $1 AND enabled',
    [DEFAULT_TENANT_ID],
  );
  // One that this version cannot read is told nothing, and the page of notifications says so.
  return rows.flatMap(({ id, rules }) => {
    const read = destinationRulesSchema.safeParse(rules);
    return read.success ? [{ id, rules: read.data }] : [];
  });
}

async function write(client: PoolClient, notices: readonly Notice[], now: Date): Promise<void> {
  if (notices.length === 0) return;
  await client.query(
    `INSERT INTO notices (tenant_id, destination_id, subject_id, subject, held, created_at)
     SELECT $1, r.destination_id, r.subject_id, r.subject, r.held, $3
       FROM jsonb_to_recordset($2::jsonb)
         AS r(destination_id uuid, subject_id uuid, subject text, held boolean)
     ON CONFLICT DO NOTHING`,
    [DEFAULT_TENANT_ID, JSON.stringify(notices), now],
  );
}

/** Tells whoever has to know that these alerts are new. */
export async function queueAlerts(
  client: PoolClient,
  alerts: readonly Pick<Alert, 'id' | 'level'>[],
  now: Date,
): Promise<void> {
  if (alerts.length === 0) return;
  const notices = (await listeners(client)).flatMap(({ id, rules }) => {
    const working = inWorkingHours(rules, now);
    return alerts.flatMap((alert): Notice[] => {
      const when = whenTold(rules, alert.level, working);
      if (when === 'never') return [];
      const held = when === 'later';
      return [{ destination_id: id, subject_id: alert.id, subject: 'alert', held }];
    });
  });
  await write(client, notices, now);
}

/** Of what is done in a case, what others are told. */
const TOLD: ReadonlySet<CaseAction['kind']> = new Set([
  'opened',
  'owner',
  'closed',
  'reopened',
  // Somebody has to approve it (S36).
  'asked',
]);

/** What somebody approved and was not done is of whoever has to do it by hand (S36). */
const isTold = (action: CaseAction): boolean =>
  action.kind === 'ran' ? action.state !== 'done' : TOLD.has(action.kind);

/** Tells whoever has to know that this happened in a case. */
export async function queueCaseEntry(
  client: PoolClient,
  entryId: string,
  action: CaseAction,
  now: Date,
): Promise<void> {
  if (!isTold(action)) return;
  const notices = (await listeners(client)).flatMap(({ id, rules }): Notice[] =>
    rules.cases
      ? [
          {
            destination_id: id,
            subject_id: entryId,
            subject: 'case',
            held: !inWorkingHours(rules, now),
          },
        ]
      : [],
  );
  await write(client, notices, now);
}
