/**
 * A summary of a case that an AI writes (S37, ARCHITECTURE §7.8 and §9). There is none until the
 * configuration of the server says with which service. Then it is asked for by a person, who sees
 * before all that the service is going to be sent.
 */
import { z } from 'zod';
import { queryBooleanSchema } from './api.js';
import { playbookLanguageSchema } from './playbook.js';

/** Of what the AI writes. What is longer is cut. */
export const MAX_SUMMARY_LENGTH = 4_000;

/** With whom a summary is written, as the configuration of the server says. */
export const summaryWriterSchema = z.object({
  /** Where the service is, without its path: `api.example.com`, `10.0.0.5:11434`. */
  host: z.string().min(1),
  model: z.string().min(1),
  /** The service is in the own network, so what it is sent does not leave it. */
  inside: z.boolean(),
});
export type SummaryWriter = z.infer<typeof summaryWriterSchema>;

const choices = {
  /** In which language it is written. */
  lang: playbookLanguageSchema.default('en'),
};

/** `GET /api/cases/:id/summary`: what would be sent. */
export const caseSummaryQuerySchema = z.object({
  ...choices,
  /** Also what people wrote in the case: its title, the comments, the notes and the reasons. */
  written: queryBooleanSchema.optional(),
});
export type CaseSummaryQuery = z.input<typeof caseSummaryQuerySchema>;

const sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);

export const caseSummaryDraftSchema = z.object({
  writer: summaryWriterSchema,
  /** What the AI is told to do, the same for every case. */
  instructions: z.string().min(1),
  /** What it is told of the case, with a label in the place of each name. */
  facts: z.string().min(1),
  /** How many names have a label. */
  labels: z.int().nonnegative(),
  /**
   * The words that somebody wrote which are in it, and how many of them are a label now. Whoever
   * tries passwords tries `admin` and `mail`, so a name of the case can also be a word.
   */
  written: z.object({ words: z.int().nonnegative(), labels: z.int().nonnegative() }),
  /** Of the instructions and the facts: by it, what is sent is what somebody saw. */
  sha256: sha256Schema,
});
export type CaseSummaryDraft = z.infer<typeof caseSummaryDraftSchema>;

/** `POST /api/cases/:id/summary`: asks for it, and leaves it in the case. */
export const caseSummaryBodySchema = z.strictObject({
  ...choices,
  /** As in the query. */
  written: z.boolean().default(false),
  /** Of what the person saw. If the case is another one since then, nothing is sent. */
  sha256: sha256Schema,
});
export type CaseSummaryBody = z.input<typeof caseSummaryBodySchema>;

/** Why there is no summary, in the `path` of the errors of a `502`; `message` is the status. */
export const SUMMARY_ERRORS = [
  'unreachable',
  'certificate',
  'refused',
  'not_allowed',
  'gone',
  'busy',
  'failing',
  /** It answered something else, or nothing. */
  'unreadable',
] as const;
export type SummaryError = (typeof SUMMARY_ERRORS)[number];
