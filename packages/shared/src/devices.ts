/**
 * Devices that send syslog (S65, ARCHITECTURE §8.25): a firewall, a switch, or any machine on
 * which nothing of Ámbar's is installed. Somebody says its name, the address that it sends from
 * and what it is, and the syslog collector of the installation takes messages from that address
 * and from no other.
 */
import { z } from 'zod';
import { ipAddressSchema, utcTimestampSchema } from './events.js';
import { hostNameSchema } from './hosts.js';

/**
 * What a device is, which says how its messages are read: a FortiGate by its own parser, a Linux
 * by the one of its log, and anything else as plain syslog.
 */
export const DEVICE_KINDS = ['fortigate', 'mikrotik', 'linux', 'other'] as const;
export const deviceKindSchema = z.enum(DEVICE_KINDS);
export type DeviceKind = z.infer<typeof deviceKindSchema>;

export const MAX_DEVICES = 200;
/** How many addresses that are of no device the collector tells about, the last ones that it saw. */
export const MAX_REFUSED = 20;

const timezoneSchema = z
  .string()
  .min(1)
  .max(64)
  .refine(
    (zone) => {
      try {
        new Intl.DateTimeFormat('en-US', { timeZone: zone });
        return true;
      } catch {
        return false;
      }
    },
    { message: 'unknown IANA time zone' },
  );

/** Addresses that nobody sends from: of nobody yet, of everybody, and of many at once. */
const NOBODYS = /^(?:0\.|255\.255\.255\.255$|22[4-9]\.|23\d\.|::$|ff)/i;

const HEX_GROUP = /^[0-9a-f]{1,4}$/i;

/** The eight numbers of an IPv6 address written with letters only, or undefined when it is not one. */
function groupsOf(text: string): number[] | undefined {
  const halves = text.split('::');
  if (halves.length > 2) return undefined;
  const [head, tail] = halves.map((part) => (part === '' ? [] : part.split(':')));
  const said = [...(head ?? []), ...(tail ?? [])];
  const left = 8 - said.length;
  if (halves.length === 1 ? left !== 0 : left < 1) return undefined;
  if (!said.every((group) => HEX_GROUP.test(group))) return undefined;
  const zeros = Array.from({ length: halves.length === 2 ? left : 0 }, () => '0');
  return [...(head ?? []), ...zeros, ...(tail ?? [])].map((group) => Number.parseInt(group, 16));
}

/**
 * The IPv4 address that an IPv6 one stands for (`::ffff:10.20.0.1`), also when it is written with
 * letters (`::ffff:a14:1`, `0:0:0:0:0:ffff:0a14:0001`). The collector hears such a device from its
 * IPv4 address, so it is the same device: kept as IPv6, two could have one address, and the
 * second would take what the first one sends.
 */
function mappedAddress(text: string): string {
  const dotted = text.replace(/^::ffff:(?=\d+\.)/i, '');
  const groups = groupsOf(dotted);
  if (groups === undefined) return dotted;
  const [high = 0, low = 0] = groups.slice(6);
  const mapped = groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff;
  return mapped ? [high >> 8, high & 0xff, low >> 8, low & 0xff].join('.') : dotted;
}

export const deviceAddressSchema = z
  .string()
  .trim()
  .transform(mappedAddress)
  .pipe(ipAddressSchema)
  .refine((address) => !NOBODYS.test(address), { message: 'no device sends from this address' });

export const deviceSchema = z.object({
  /** As its messages call it, and as the page of the hosts does. */
  name: z.string().min(1),
  address: ipAddressSchema,
  kind: deviceKindSchema,
  /** For the messages that do not say in which time zone their time is. */
  timezone: z.string().min(1),
  createdAt: utcTimestampSchema,
  createdBy: z.string(),
});
export type Device = z.infer<typeof deviceSchema>;

/** An address that sent something and is of no device: nothing of it was taken. */
export const refusedAddressSchema = z.object({
  address: ipAddressSchema,
  lastSeenAt: utcTimestampSchema,
  /**
   * It is Docker, in the machine of the collector, and no device: what comes over IPv6 and what
   * that machine sends to itself arrives from its address, so nobody can say whose it was (S78).
   */
  docker: z.boolean().optional(),
});
export type RefusedAddress = z.infer<typeof refusedAddressSchema>;

export const deviceListSchema = z.object({
  items: z.array(deviceSchema),
  collector: z.object({
    /** Whether the installation has a collector, which `./deploy/ambar syslog on` gives it. */
    on: z.boolean(),
    /** Whether it asked which devices there are in the last minute: it asks every few seconds. */
    working: z.boolean(),
    /** When it last asked; null when it has not since the server started. */
    lastSeenAt: utcTimestampSchema.nullable(),
    /** Where it listens, over TCP and over UDP. */
    port: z.number().int().min(1).max(65535),
    /**
     * Who else sent something in the last hour, the last ones first. A firewall has many addresses,
     * and the one that it sends from may not be the one that somebody wrote.
     */
    refused: z.array(refusedAddressSchema),
    /** The devices that it cannot listen to, as one of IPv6 in a machine that has none (S78). */
    unheard: z.array(z.string()),
  }),
});
export type DeviceList = z.infer<typeof deviceListSchema>;

export const deviceCreateBodySchema = z
  .object({
    name: hostNameSchema,
    address: deviceAddressSchema,
    kind: deviceKindSchema,
    timezone: timezoneSchema,
  })
  .strict();
export type DeviceCreateBody = z.infer<typeof deviceCreateBodySchema>;

export const devicePatchBodySchema = deviceCreateBodySchema
  .omit({ name: true })
  .partial()
  .strict()
  .refine((body) => Object.values(body).some((value) => value !== undefined), {
    message: 'send address, kind, timezone or several of them',
  });
export type DevicePatchBody = z.infer<typeof devicePatchBodySchema>;

/** What the collector says each time that it asks which devices there are. */
export const collectorReportBodySchema = z
  .object({
    refused: z.array(refusedAddressSchema).max(MAX_REFUSED),
    unheard: z.array(hostNameSchema).max(MAX_DEVICES).optional(),
  })
  .strict();
export type CollectorReportBody = z.infer<typeof collectorReportBodySchema>;

/** What the collector is told: from whom to take messages, and what they are. */
export const collectorDevicesSchema = z.object({
  items: z.array(deviceSchema.pick({ name: true, address: true, kind: true, timezone: true })),
});
export type CollectorDevices = z.infer<typeof collectorDevicesSchema>;
