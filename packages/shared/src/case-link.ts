/** What an alert says of the case that it is in (S33); the rest of a case is in `cases.ts`. */
import { z } from 'zod';

export const CASE_STATES = ['open', 'closed'] as const;
export const caseStateSchema = z.enum(CASE_STATES);
export type CaseState = z.infer<typeof caseStateSchema>;

export const caseLinkSchema = z.object({
  id: z.uuid(),
  /** What people call it by: 1, 2, 3… */
  number: z.int().positive(),
  title: z.string().min(1),
  state: caseStateSchema,
});
export type CaseLink = z.infer<typeof caseLinkSchema>;
