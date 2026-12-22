/** What the Events page looks for, read from and written to the URL (ARCHITECTURE §11). */
import { editSearch } from '@centinela/shared';
import { applyParamUpdates, readTextParam, type ParamUpdates } from '../../lib/search-params';
import { rangeQuery, readTimeRange, type TimeRange } from '../../lib/time-range';

/** The fields whose most frequent values are always beside the events. */
export const COMMON_FIELDS = ['host', 'user', 'ip', 'action', 'outcome', 'source'] as const;
/** Fields someone adds to those. */
export const MAX_ADDED_FIELDS = 6;

export interface EventSearch {
  /** In the search language; it may have a mistake, since anyone can write a link. */
  q: string;
  range: TimeRange;
  /** Fields added to the common ones. */
  fields: string[];
}

/**
 * The search in the URL. A link can name one of the common fields by itself
 * (`/events?ip=203.0.113.45`, as the lists of other pages do); it becomes part of the text,
 * so the box always says everything that is being looked for.
 */
export function readEventSearch(params: URLSearchParams): EventSearch {
  let q = params.get('q')?.trim() ?? '';
  for (const field of COMMON_FIELDS) {
    const value = readTextParam(params, field);
    if (value === undefined) continue;
    const editor = editSearch(q);
    if (editor.useOf(field, value) !== 'kept') q = editor.toggle(field, value, 'kept');
  }
  const added = (params.get('fields') ?? '').split(',').map((name) => name.trim());
  const fields = [...new Set(added)].filter(
    (name) => name !== '' && !(COMMON_FIELDS as readonly string[]).includes(name),
  );
  return { q, range: readTimeRange(params), fields: fields.slice(0, MAX_ADDED_FIELDS) };
}

/** The URL once `q` is searched for: it says it all, and the drawer of an event closes. */
export function writeEventSearch(params: URLSearchParams, q: string): URLSearchParams {
  const updates: Record<string, string | undefined> = { q: q.trim(), event: undefined };
  for (const field of COMMON_FIELDS) updates[field] = undefined;
  return applyParamUpdates(params, updates satisfies ParamUpdates);
}

/** What every request about the events found asks for. */
export function eventConditions(search: EventSearch, now = Date.now()) {
  return { q: search.q, ...rangeQuery(search.range, now) };
}
export type EventConditions = ReturnType<typeof eventConditions>;
