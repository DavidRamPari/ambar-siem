/**
 * The tasks of the cases (S36, ARCHITECTURE §7.6 and §8.16). What changes one takes the client
 * of a transaction in which `lockCase` found its case.
 */
import {
  DEFAULT_TENANT_ID,
  caseTaskSchema,
  type CaseTask,
  type GuideStep,
  type TaskState,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { toCount } from './sql.js';

type Queryable = Pool | PoolClient;

interface TaskRow {
  id: string;
  text: string;
  state: string;
  guide_rule: string | null;
  guide_title: string | null;
  guide_part: string | null;
  added_at: Date;
  added_by: string;
  ended_at: Date | null;
  ended_by: string | null;
  note: string | null;
}

const COLUMNS = `id, text, state, guide_rule, guide_title, guide_part, added_at, added_by,
  ended_at, ended_by, note`;

const fromRow = (row: TaskRow): CaseTask =>
  caseTaskSchema.parse({
    id: row.id,
    text: row.text,
    state: row.state,
    guide:
      row.guide_rule === null
        ? null
        : { ruleId: row.guide_rule, title: row.guide_title, part: row.guide_part },
    addedAt: row.added_at.toISOString(),
    addedBy: row.added_by,
    endedAt: row.ended_at?.toISOString() ?? null,
    endedBy: row.ended_by,
    note: row.note,
  });

/** In the order in which they were added. */
export async function tasksOfCase(db: Queryable, caseId: string): Promise<CaseTask[]> {
  const { rows } = await db.query<TaskRow>(
    `SELECT ${COLUMNS} FROM case_tasks WHERE tenant_id = $1 AND case_id = $2 ORDER BY seq`,
    [DEFAULT_TENANT_ID, caseId],
  );
  return rows.map(fromRow);
}

/** The steps of guides that are tasks of a case already. */
export async function addedSteps(db: Queryable, caseId: string): Promise<GuideStep[]> {
  const { rows } = await db.query<{ rule: string; part: GuideStep['part']; index: number }>(
    `SELECT guide_rule AS rule, guide_part AS part, guide_index AS index FROM case_tasks
      WHERE tenant_id = $1 AND case_id = $2 AND guide_rule IS NOT NULL`,
    [DEFAULT_TENANT_ID, caseId],
  );
  return rows.map(({ rule: ruleId, part, index }) => ({ ruleId, part, index }));
}

export async function countTasks(client: PoolClient, caseId: string): Promise<number> {
  const { rows } = await client.query<{ count: string }>(
    'SELECT count(*) AS count FROM case_tasks WHERE tenant_id = $1 AND case_id = $2',
    [DEFAULT_TENANT_ID, caseId],
  );
  return toCount(rows[0]?.count);
}

export interface NewTask {
  text: string;
  /** The step that it is, with the title that its rule has now. */
  guide: (GuideStep & { title: string }) | null;
}

/** Adds them in this order, and gives those that were not there: a step is a task once. */
export async function insertTasks(
  client: PoolClient,
  caseId: string,
  tasks: readonly NewTask[],
  by: string,
  now: Date,
): Promise<{ id: string; text: string }[]> {
  const added: { id: string; text: string }[] = [];
  for (const { text, guide } of tasks) {
    const { rows } = await client.query<{ id: string; text: string }>(
      `INSERT INTO case_tasks (tenant_id, id, case_id, text, guide_rule, guide_title, guide_part,
                               guide_index, added_at, added_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       ON CONFLICT (tenant_id, case_id, guide_rule, guide_part, guide_index) DO NOTHING
       RETURNING id, text`,
      [
        DEFAULT_TENANT_ID,
        uuidv7(),
        caseId,
        text,
        guide?.ruleId,
        guide?.title,
        guide?.part,
        guide?.index,
        now,
        by,
      ],
    );
    added.push(...rows);
  }
  return added;
}

export async function getTask(
  client: PoolClient,
  caseId: string,
  id: string,
): Promise<CaseTask | undefined> {
  const { rows } = await client.query<TaskRow>(
    `SELECT ${COLUMNS} FROM case_tasks WHERE tenant_id = $1 AND case_id = $2 AND id = $3`,
    [DEFAULT_TENANT_ID, caseId, id],
  );
  return rows[0] && fromRow(rows[0]);
}

/** Says that a task is done or not needed, or that it has to be done after all. */
export async function writeTask(
  client: PoolClient,
  id: string,
  { state, note, by, now }: { state: TaskState; note: string | null; by: string; now: Date },
): Promise<void> {
  const over = state !== 'open';
  await client.query(
    `UPDATE case_tasks SET state = $3, note = $4, ended_at = $5, ended_by = $6
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, state, note, over ? now : null, over ? by : null],
  );
}
