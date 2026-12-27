/** What a host has in it that sends, by what it sent (S67). */
import type { SourceType } from '@centinela/shared';

const PLACES = {
  linux: ['linux_auth', 'journald', 'nginx_access', 'apache_access', 'sysmon_linux'],
  windows: ['windows_event', 'sysmon'],
  fortigate: ['fortigate'],
  mikrotik: ['mikrotik'],
  syslog: ['syslog'],
} as const satisfies Record<string, readonly SourceType[]>;
export type Place = keyof typeof PLACES;

export const placesOf = (sources: readonly SourceType[]): Place[] =>
  (Object.keys(PLACES) as Place[]).filter((place) =>
    (PLACES[place] as readonly SourceType[]).some((source) => sources.includes(source)),
  );

/** Whether it sends syslog and has nothing installed, so it is added again as a device. */
export const isDevice = (sources: readonly SourceType[]): boolean => {
  const places = placesOf(sources);
  return places.length > 0 && !places.includes('linux') && !places.includes('windows');
};
