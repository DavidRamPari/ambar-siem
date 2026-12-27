/** Hosts (S14), and the devices that send syslog (S65), over the typed client. */
import {
  deviceListSchema,
  deviceSchema,
  hostCreatedSchema,
  hostListSchema,
  hostRetiredSchema,
  hostSummarySchema,
  unreadLinesSchema,
  type DeviceCreateBody,
  type DevicePatchBody,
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
  retire: (name: string) =>
    apiRequest(`/hosts/${enc(name)}/retire`, hostRetiredSchema, { method: 'POST' }),
};

export const devicesApi = {
  list: (signal?: AbortSignal) => apiRequest('/devices', deviceListSchema, { signal }),
  create: (body: DeviceCreateBody) =>
    apiRequest('/devices', deviceSchema, { method: 'POST', json: body }),
  update: (name: string, body: DevicePatchBody) =>
    apiRequest(`/devices/${enc(name)}`, deviceSchema, { method: 'PATCH', json: body }),
  remove: (name: string) =>
    apiRequest(`/devices/${enc(name)}`, z.undefined(), { method: 'DELETE' }),
};
