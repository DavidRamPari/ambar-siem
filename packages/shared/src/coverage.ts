/**
 * What the rules have to look at (S29, ARCHITECTURE §5.11). A rule finds nothing when no log of
 * the kind that it asks for arrives, and nobody notices.
 */
import { z } from 'zod';
import { logSourceSchema } from './events.js';

/** What somebody connects: a program or a log to turn on, in one kind of machine or service. */
export const FEEDS = [
  'windows_sysmon',
  'windows_security',
  'windows_powershell',
  'windows_channels',
  'linux_sysmon',
  'linux_logs',
  'web_access',
  'fortigate',
  'mikrotik',
  'm365',
  /** Not a log: the lists of threat indicators that events are compared with (S27). */
  'threat_lists',
] as const;
export const feedSchema = z.enum(FEEDS);
export type Feed = z.infer<typeof feedSchema>;

/** Whoever has sent nothing for this long is not connected any more. */
export const CONNECTED_DAYS = 7;
/**
 * How long a kind of log is remembered of somebody who is connected. Some are rare: a driver is
 * loaded when a machine starts.
 */
export const REMEMBERED_DAYS = 30;

const countSchema = z.number().int().nonnegative();

export const feedCoverageSchema = z.object({
  feed: feedSchema,
  /** Enabled rules that look at its logs. */
  rules: countSchema,
  /** Those of them that have nothing to look at, neither from this feed nor from another. */
  waiting: countSchema,
  /** Techniques that no rule can see today, and that one of the rules that wait would. */
  techniques: countSchema,
  /** Whether something of it has arrived. */
  arrives: z.boolean(),
  /** Machines that send it, and those of the same system that send other things and not this. */
  machines: z.object({ sending: countSchema, without: countSchema }),
  /** What it can send and does not arrive, with how many rules wait for it. */
  missing: z.array(z.object({ logsource: logSourceSchema, rules: countSchema })),
});
export type FeedCoverage = z.infer<typeof feedCoverageSchema>;

export const coverageResponseSchema = z.object({
  rules: z.object({ enabled: countSchema, waiting: countSchema }),
  /** Techniques with an enabled rule, and those of them that a rule can see today. */
  techniques: z.object({ withRules: countSchema, seen: countSchema }),
  /** Those that rules look at, the ones that more rules wait for first. */
  feeds: z.array(feedCoverageSchema),
  /** Machines of which it is not known what they send: nothing since the last update. */
  unknown: countSchema,
});
export type CoverageResponse = z.infer<typeof coverageResponseSchema>;
