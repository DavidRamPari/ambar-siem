import { weekSchema } from '@centinela/shared';

export const caseReportPath = (id: string): string => `/cases/${id}/report`;
export const weekPath = (week: string): string => `/reports?week=${week}`;

/** The week that an address asks for, if it is one. */
export const weekIn = (params: URLSearchParams): string | undefined =>
  weekSchema.safeParse(params.get('week')).data;
