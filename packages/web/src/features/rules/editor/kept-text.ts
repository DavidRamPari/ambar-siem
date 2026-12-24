/**
 * What somebody is writing, kept in the tab until it is saved: a session can end in the middle,
 * and a link can be pressed by mistake. What is read back is untrusted, as anything in there.
 */
import { MAX_RULE_LENGTH } from '@centinela/shared';
import { z } from 'zod';

const PREFIX = 'ambar.rule-text.';

const keptTextSchema = z.object({
  text: z.string().max(MAX_RULE_LENGTH),
  /** The version of the rule that it was begun from; null when it is a new one. */
  version: z.number().int().positive().nullable(),
});
export type KeptText = z.infer<typeof keptTextSchema>;

/** `of` is what it is the text of: the id of a rule, or what a new one begins with. */
export function readKeptText(of: string): KeptText | null {
  try {
    const kept = keptTextSchema.safeParse(
      JSON.parse(window.sessionStorage.getItem(PREFIX + of) ?? 'null'),
    );
    return kept.success ? kept.data : null;
  } catch {
    return null;
  }
}

export function keepText(of: string, kept: KeptText): void {
  try {
    window.sessionStorage.setItem(PREFIX + of, JSON.stringify(kept));
  } catch {
    // No room or no storage: what is on the screen is still there.
  }
}

export function forgetText(of: string): void {
  try {
    window.sessionStorage.removeItem(PREFIX + of);
  } catch {
    // It was not kept either.
  }
}
