/** Alert list filters, read from and written to the URL (ARCHITECTURE §11). */
import {
  ALERT_ORDERS,
  ALERT_STATUSES,
  LEVELS,
  techniqueIdSchema,
  type AlertOrder,
  type AlertStatus,
  type Level,
} from '@centinela/shared';
import type { QueryParams } from '../../api/client';
import { readListParam, readTextParam } from '../../lib/search-params';
import { rangeQuery, readTimeRange, type TimeRange } from '../../lib/time-range';

export const ALERT_TEXT_FILTERS = ['host', 'ip', 'user', 'technique', 'ruleId'] as const;
export type AlertTextFilter = (typeof ALERT_TEXT_FILTERS)[number];

export interface AlertFilters {
  status: AlertStatus[];
  level: Level[];
  text: Partial<Record<AlertTextFilter, string>>;
  range: TimeRange;
  sort: AlertOrder;
}

export function readAlertFilters(params: URLSearchParams): AlertFilters {
  const text: Partial<Record<AlertTextFilter, string>> = {};
  for (const key of ALERT_TEXT_FILTERS) {
    const value = readTextParam(params, key);
    if (value === undefined) continue;
    if (key === 'technique') {
      const technique = techniqueIdSchema.safeParse(value.toUpperCase());
      if (technique.success) text.technique = technique.data;
    } else {
      text[key] = value;
    }
  }
  return {
    status: readListParam(params, 'status', ALERT_STATUSES),
    level: readListParam(params, 'level', LEVELS),
    text,
    range: readTimeRange(params),
    sort: ALERT_ORDERS.find((order) => order === params.get('sort')) ?? 'recent',
  };
}

/** What the list is narrowed by, but for its period. */
export const alertConditions = ({ status, level, text }: AlertFilters): QueryParams => ({
  status,
  level,
  ...text,
});

export function alertQueryParams(filters: AlertFilters, now = Date.now()): QueryParams {
  return {
    ...alertConditions(filters),
    ...rangeQuery(filters.range, now),
    // The usual order is not said, so the address of the list stays short.
    ...(filters.sort === 'recent' ? {} : { sort: filters.sort }),
    limit: 50,
  };
}
