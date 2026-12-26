/**
 * What the magnifying glass of a phone says to the page of events: whoever pressed it is going to
 * write, so the box is ready for it (S54).
 */
import { z } from 'zod';

const toSearchSchema = z.object({ toSearch: z.literal(true) });
export const TO_SEARCH: z.infer<typeof toSearchSchema> = { toSearch: true };

export const isToSearch = (state: unknown): boolean => toSearchSchema.safeParse(state).success;
