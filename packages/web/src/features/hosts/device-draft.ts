/** What somebody writes of a device that sends syslog (S65), and what is wrong with it. */
import {
  MAX_DEVICES,
  deviceAddressSchema,
  type Device,
  type DeviceKind,
  type DeviceList,
} from '@centinela/shared';
import type { TFunction } from 'i18next';
import { ApiError } from '../../api/client';
import { ownTimeZone } from '../../lib/time-zone';

export interface DeviceDraft {
  kind: DeviceKind;
  address: string;
  timezone: string;
}

/** The firewall is what most of them are, and its clock is hardly ever in another zone. */
export const newDevice = (): DeviceDraft => ({
  kind: 'fortigate',
  address: '',
  timezone: ownTimeZone(),
});

export const draftOfDevice = ({ kind, address, timezone }: Device): DeviceDraft => ({
  kind,
  address,
  timezone,
});

/**
 * Whether the zone of its clock matters: a FortiGate says it in each message, and a MikroTik says no
 * time at all, so the one of its messages is when they arrive.
 */
export const asksForZone = (kind: DeviceKind): boolean =>
  kind !== 'fortigate' && kind !== 'mikrotik';

export const isAddress = (text: string): boolean => deviceAddressSchema.safeParse(text).success;

/** Why the server did not take it, in words; undefined for what is not about these fields. */
export function refusalOfDevice(
  t: TFunction,
  error: unknown,
  { address, devices }: { address: string; devices: DeviceList | undefined },
): string | undefined {
  if (!(error instanceof ApiError) || error.status !== 409) return undefined;
  const path = error.problem?.errors?.[0]?.path;
  if (path === undefined) return t('hosts.device.full', { max: MAX_DEVICES });
  if (path === 'name') return t('hosts.device.nameTaken');
  const has = devices?.items.find((device) => device.address === address.trim());
  return has === undefined
    ? t('hosts.device.addressTaken')
    : t('hosts.device.addressTakenBy', { host: has.name });
}
