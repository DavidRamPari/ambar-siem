/** What a search of events finds (S20), over the typed client. */
import {
  eventHistogramSchema,
  eventValuesSchema,
  savedSearchListSchema,
  savedSearchSchema,
  type EventExportFormat,
  type SavedSearchBody,
} from '@centinela/shared';
import { z } from 'zod';
import { API_BASE, apiRequest, toSearchParams, type QueryParams } from '../../api/client';

export const eventsApi = {
  histogram: (params: QueryParams, signal?: AbortSignal) =>
    apiRequest('/events/histogram', eventHistogramSchema, { params, signal }),
  values: (params: QueryParams, signal?: AbortSignal) =>
    apiRequest('/events/values', eventValuesSchema, { params, signal }),
  savedSearches: (signal?: AbortSignal) =>
    apiRequest('/searches', savedSearchListSchema, { signal }),
  saveSearch: (body: SavedSearchBody) =>
    apiRequest('/searches', savedSearchSchema, { method: 'POST', json: body }),
  deleteSearch: (id: string) =>
    apiRequest(`/searches/${encodeURIComponent(id)}`, z.undefined(), { method: 'DELETE' }),
};

/** The address of the file with the events found: the browser downloads it as it is written. */
export const exportUrl = (conditions: QueryParams, format: EventExportFormat): string =>
  `${API_BASE}/events/export?${toSearchParams({ ...conditions, format }).toString()}`;
