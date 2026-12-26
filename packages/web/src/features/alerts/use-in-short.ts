/**
 * What the rules of some alerts alert of, each in a sentence and in the language of the page (S54,
 * `GET /api/playbooks/in-short`). A list shows it under the title, which is in English and written
 * for whoever knows the rule. Without it the list is as good as before, so nothing waits for it.
 */
import { inShortResponseSchema, MAX_IN_SHORT, type Alert } from '@centinela/shared';
import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { apiRequest } from '../../api/client';
import { isLanguage } from '../../i18n';

const NOTHING: ReadonlyMap<string, string> = new Map();

/** By the id of each rule. */
export function useInShort(
  alerts: readonly Pick<Alert, 'ruleId' | 'ruleType'>[],
): ReadonlyMap<string, string> {
  const { i18n } = useTranslation();
  const lang = isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
  // The monitors say what they are about in their title.
  const rules = [
    ...new Set(alerts.flatMap(({ ruleId, ruleType }) => (ruleType === 'system' ? [] : [ruleId]))),
  ]
    .slice(0, MAX_IN_SHORT)
    .sort()
    .join(',');
  const { data } = useQuery({
    queryKey: ['playbooks', 'in-short', lang, rules],
    queryFn: ({ signal }) =>
      apiRequest('/playbooks/in-short', inShortResponseSchema, { params: { lang, rules }, signal }),
    enabled: rules !== '',
    // The playbooks only change when the server is started again with others.
    staleTime: 60 * 60 * 1000,
    // A list that grows keeps the sentences that it has while it asks for the rest.
    placeholderData: (previous) => previous,
  });
  return useMemo(
    () => (data ? new Map(data.items.map(({ ruleId, text }) => [ruleId, text])) : NOTHING),
    [data],
  );
}
