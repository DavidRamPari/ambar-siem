/** The playbook of a rule, from whoever answers for it: the demo on the web has the real ones. */
import {
  playbookResponseSchema,
  type PlaybookLanguage,
  type PlaybookResponse,
} from '@centinela/shared';

export async function playbookOf(
  ruleId: string,
  lang: PlaybookLanguage,
): Promise<PlaybookResponse['playbook'] | null> {
  const url = new URL(`/api/rules/${ruleId}/playbook?lang=${lang}`, window.location.origin);
  const res = await window.fetch(url);
  return res.ok ? playbookResponseSchema.parse(await res.json()).playbook : null;
}
