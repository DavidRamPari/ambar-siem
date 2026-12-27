/**
 * Content-pack playbooks (session S7): `GET /api/rules/:id/playbook?lang=en|es`. Playbooks
 * are AI-generated from SigmaHQ rules (DRL 1.1), so the response always carries the rule's
 * attribution and the generator's notice; the dashboard shows both.
 */
import { z } from 'zod';
import { licenseSchema } from './alerts.js';

export const PLAYBOOK_LANGUAGES = ['en', 'es'] as const;
export const playbookLanguageSchema = z.enum(PLAYBOOK_LANGUAGES);
export type PlaybookLanguage = z.infer<typeof playbookLanguageSchema>;

export const playbookQuerySchema = z.object({
  /** In which language it is written. */
  lang: playbookLanguageSchema.default('en'),
});
export type PlaybookQuery = z.infer<typeof playbookQuerySchema>;

const text = z.string().min(1).max(4000);
const textList = z.array(text).min(1).max(20);

export const playbookSchema = z.object({
  summary: text,
  whatItDetects: text,
  whyItMatters: text,
  triageSteps: textList,
  falsePositives: textList,
  responseSteps: textList,
  severityRationale: text,
});
export type Playbook = z.infer<typeof playbookSchema>;

export const playbookResponseSchema = z.object({
  ruleId: z.guid(),
  lang: playbookLanguageSchema,
  playbook: playbookSchema,
  /** Attribution of the rule the playbook was written from. */
  rule: z.object({
    title: z.string(),
    author: z.string().nullable(),
    url: z.string().nullable(),
    license: licenseSchema.nullable(),
  }),
  generated: z.object({
    tool: z.string(),
    model: z.string(),
    at: z.string(),
    /** `unreviewed` until a person checks the content. */
    review: z.string(),
    notice: z.string(),
  }),
  /** The day the rule was changed, when nobody has read the playbook with it since (S31, S60). */
  ruleChanged: z.iso.date().nullable(),
});
export type PlaybookResponse = z.infer<typeof playbookResponseSchema>;

/** As many as a page of alerts can have, with room. */
export const MAX_IN_SHORT = 100;
/** The longest that a sentence is. */
export const MAX_IN_SHORT_LENGTH = 300;

export const inShortQuerySchema = z.object({
  /** In which language it is written. */
  lang: playbookLanguageSchema.default('en'),
  /** The ids of the rules, with commas between them. */
  rules: z
    .string()
    .max(MAX_IN_SHORT * 80)
    .transform((text) => [...new Set(text.split(',').map((id) => id.trim()))])
    .pipe(z.array(z.string().min(1).max(80)).min(1).max(MAX_IN_SHORT)),
});
export type InShortQuery = z.infer<typeof inShortQuerySchema>;

/** What each rule alerts of, in a sentence (S54): the first one of its playbook. */
export const inShortResponseSchema = z.object({
  /** Those that have a playbook. */
  items: z.array(z.object({ ruleId: z.string(), text: z.string().max(MAX_IN_SHORT_LENGTH) })),
});
export type InShortResponse = z.infer<typeof inShortResponseSchema>;
