/** The time zone of whoever is looking, which is almost always the one of the office. */
export const ownTimeZone = (): string => new Intl.DateTimeFormat().resolvedOptions().timeZone;

/** Those that the browser knows, and the one that is chosen if it is not among them. */
export const timeZonesWith = (current: string): string[] =>
  [...new Set([...Intl.supportedValuesOf('timeZone'), 'UTC', current])].toSorted();
