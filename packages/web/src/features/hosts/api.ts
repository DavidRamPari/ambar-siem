/** Hosts (S14) over the typed client. */
import {
  hostCreatedSchema,
  hostListSchema,
  hostSummarySchema,
  unreadLinesSchema,
  type HostCreateBody,
  type HostPatchBody,
} from '@centinela/shared';
import { z } from 'zod';
import { apiRequest } from '../../api/client';

const enc = encodeURIComponent;

export const hostsApi = {
  list: (signal?: AbortSignal) => apiRequest('/hosts', hostListSchema, { signal }),
  unread: (name: string, signal?: AbortSignal) =>
    apiRequest(`/hosts/${enc(name)}/unread`, unreadLinesSchema, { signal }),
  update: (name: string, body: HostPatchBody) =>
    apiRequest(`/hosts/${enc(name)}`, hostSummarySchema, { method: 'PATCH', json: body }),
  create: (body: HostCreateBody) =>
    apiRequest('/hosts', hostCreatedSchema, { method: 'POST', json: body }),
  remove: (name: string) => apiRequest(`/hosts/${enc(name)}`, z.undefined(), { method: 'DELETE' }),
};
