/** Reports (S35): the requests about them and their hooks. */
import { caseReportSchema, weekReportSchema } from '@centinela/shared';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { API_BASE, apiRequest } from '../../api/client';
import { isLanguage } from '../../i18n';

/**
 * A report is of the moment in which somebody opens it: it does not change while they read it or
 * print it, and it is made again the next time.
 */
const OF_ITS_MOMENT = {
  staleTime: Infinity,
  gcTime: 0,
  refetchOnWindowFocus: false,
  refetchOnReconnect: false,
} as const;

function useReportLanguage() {
  const { i18n } = useTranslation();
  return isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
}

export function useCaseReport(id: string) {
  const lang = useReportLanguage();
  return useQuery({
    queryKey: ['reports', 'case', id, lang],
    queryFn: ({ signal }) =>
      apiRequest(`/cases/${id}/report`, caseReportSchema, { params: { lang }, signal }),
    ...OF_ITS_MOMENT,
  });
}

/** Where the browser follows a link to the file. */
export const evidenceUrl = (id: string): string => `${API_BASE}/cases/${id}/evidence`;

export function useWeekReport(week: string, timeZone: string, enabled = true) {
  const lang = useReportLanguage();
  return useQuery({
    queryKey: ['reports', 'week', week, timeZone, lang],
    queryFn: ({ signal }) =>
      apiRequest('/reports/week', weekReportSchema, { params: { week, timeZone, lang }, signal }),
    ...OF_ITS_MOMENT,
    enabled,
  });
}
