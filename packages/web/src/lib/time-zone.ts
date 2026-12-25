/** The time zone of whoever is looking, which is almost always the one of the office. */
export const ownTimeZone = (): string => new Intl.DateTimeFormat().resolvedOptions().timeZone;
