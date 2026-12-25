/**
 * What there is to do in a case (S36, ARCHITECTURE §7.6 and §9): what somebody writes, and the
 * steps of the guides of its rules that somebody chooses. Nothing is a task by itself.
 */
import { z } from 'zod';
import { levelSchema } from './alerts.js';
import { utcTimestampSchema } from './events.js';
import { playbookLanguageSchema } from './playbook.js';
import { isStorable } from './search.js';

export const MAX_CASE_TASKS = 200;
/** How many can be asked for at once: more than there can be, so that the answer says how many. */
export const MAX_NEW_TASKS = 500;
export const MAX_TASK_LENGTH = 500;
export const MAX_TASK_NOTE_LENGTH = 1_000;

/** `skipped`: somebody saw that it is not needed. A task is never removed. */
export const TASK_STATES = ['open', 'done', 'skipped'] as const;
export const taskStateSchema = z.enum(TASK_STATES);
export type TaskState = z.infer<typeof taskStateSchema>;

/** The parts of a guide with something to do: finding out what happened, and ending it. */
export const GUIDE_PARTS = ['triage', 'response'] as const;
export const guidePartSchema = z.enum(GUIDE_PARTS);
export type GuidePart = z.infer<typeof guidePartSchema>;

export const caseTaskSchema = z.object({
  id: z.uuid(),
  text: z.string().min(1),
  state: taskStateSchema,
  /** The rule whose guide it is a step of, which AI wrote; null for what somebody wrote. */
  guide: z.object({ ruleId: z.string(), title: z.string(), part: guidePartSchema }).nullable(),
  addedAt: utcTimestampSchema,
  addedBy: z.string().min(1),
  /** When it was done or left, by whom, and what they said; null while it is open. */
  endedAt: utcTimestampSchema.nullable(),
  endedBy: z.string().nullable(),
  note: z.string().nullable(),
});
export type CaseTask = z.infer<typeof caseTaskSchema>;

/** Somebody writes it in a line or two. */
const taskTextSchema = z
  .string()
  .trim()
  .min(1)
  .max(MAX_TASK_LENGTH)
  .refine(isStorable, 'has a character that cannot be stored');

/** A step by its place in the guide: the server reads it there, so it says what the guide says. */
const guideStepSchema = z.strictObject({
  ruleId: z.guid(),
  part: guidePartSchema,
  index: z.int().min(0).max(100),
});
export type GuideStep = z.infer<typeof guideStepSchema>;

/** `POST /api/cases/:id/tasks`. Steps that are tasks of the case already are left out. */
export const caseTasksBodySchema = z.union([
  z.strictObject({ text: taskTextSchema }),
  z.strictObject({
    steps: z.array(guideStepSchema).min(1).max(MAX_NEW_TASKS),
    /** In which language they are written in the case. */
    lang: playbookLanguageSchema,
  }),
]);
export type CaseTasksBody = z.input<typeof caseTasksBodySchema>;

/** `PATCH /api/cases/:id/tasks/:taskId`. */
export const caseTaskUpdateBodySchema = z.strictObject({
  state: taskStateSchema,
  note: z
    .string()
    .trim()
    .max(MAX_TASK_NOTE_LENGTH)
    .refine(isStorable, 'has a character that cannot be stored')
    .transform((text) => (text === '' ? null : text))
    .nullable()
    .default(null),
});
export type CaseTaskUpdateBody = z.input<typeof caseTaskUpdateBodySchema>;

export const caseTaskParamsSchema = z.object({ id: z.uuid(), taskId: z.uuid() });

/** `GET /api/cases/:id/guides?lang=es`: what the guides of its rules say to do. */
export const caseGuidesSchema = z.object({
  /** The highest rule first; those without a guide are not there. */
  items: z.array(
    z.object({
      ruleId: z.string(),
      title: z.string(),
      level: levelSchema,
      steps: z.array(
        z.object({
          part: guidePartSchema,
          index: z.int().nonnegative(),
          text: z.string(),
          /** It is a task of the case already, in whatever language. */
          added: z.boolean(),
        }),
      ),
    }),
  ),
});
export type CaseGuides = z.infer<typeof caseGuidesSchema>;
