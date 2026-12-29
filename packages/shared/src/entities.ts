/**
 * Who and what the alerts are about (S28, ARCHITECTURE §7.2, §8.11 and §9): hosts, users and
 * addresses, what an analyst says of each one, and the points of risk that its open alerts add
 * up to. The points are a sum that a person can check by hand, and nothing in it is learned.
 */
import { z } from 'zod';
import { alertSchema, levelSchema, type Level } from './alerts.js';
import { ipAddressSchema, utcTimestampSchema } from './events.js';
import { knownThreatSchema } from './indicators.js';
import { isStorable } from './search.js';

export const ENTITY_KINDS = ['host', 'user', 'address'] as const;
export const entityKindSchema = z.enum(ENTITY_KINDS);
export type EntityKind = z.infer<typeof entityKindSchema>;

/** How much it would hurt to lose it. An analyst says it; until then it is `normal`. */
export const IMPORTANCES = ['low', 'normal', 'high', 'critical'] as const;
export const importanceSchema = z.enum(IMPORTANCES);
export type Importance = z.infer<typeof importanceSchema>;

export const MAX_ENTITY_NAME_LENGTH = 512;
export const MAX_ENTITY_OWNER_LENGTH = 200;
export const MAX_ENTITY_NOTE_LENGTH = 1_000;

// ---------------------------------------------------------------------------
// Points of risk
// ---------------------------------------------------------------------------

/**
 * What an open alert adds, for its level. A level of risk begins where one alert of it takes, so
 * a host with one critical alert of today is critical, and so is one with two high ones.
 */
export const RISK_POINTS: Readonly<Record<Level, number>> = {
  informational: 0,
  low: 4,
  medium: 16,
  high: 40,
  critical: 80,
};

/** What is left of it for how long ago the alert was last seen, and nothing past the last one. */
export const RISK_AGES = [
  { days: 1, share: 1 },
  { days: 7, share: 0.5 },
  { days: 30, share: 0.25 },
] as const;
export const RISK_DAYS = 30;

/** What the sum is multiplied by. */
export const RISK_IMPORTANCE: Readonly<Record<Importance, number>> = {
  low: 0.5,
  normal: 1,
  high: 1.5,
  critical: 2,
};

/** The level of so many points; null when there are none. */
export function riskLevel(points: number): Level | null {
  if (points <= 0) return null;
  if (points >= RISK_POINTS.critical) return 'critical';
  if (points >= RISK_POINTS.high) return 'high';
  return points >= RISK_POINTS.medium ? 'medium' : 'low';
}

// ---------------------------------------------------------------------------
// Accounts that are nobody
// ---------------------------------------------------------------------------

/**
 * Accounts that every machine has, by their names in English and in the languages of Windows
 * that translate them. The `root` of one server is not the one of another, so what their alerts
 * add up to would say nothing: the host is where to look.
 */
const SHARED_ACCOUNTS: ReadonlySet<string> = new Set([
  'root',
  'nobody',
  'daemon',
  'www-data',
  'system',
  'sistema',
  'système',
  'local service',
  'servicio local',
  'service local',
  'lokaler dienst',
  'serviço local',
  'network service',
  'servicio de red',
  'servicio de red local',
  'service réseau',
  'netzwerkdienst',
  'serviço de rede',
  'anonymous logon',
  'inicio de sesión anónimo',
  'ouverture de session anonyme',
  'anonymous-anmeldung',
  'iusr',
  'defaultaccount',
  'wdagutilityaccount',
  '-',
]);

/**
 * An account that Windows makes for one session, with the number of the session in its name, and
 * throws away after it (S82):
 *
 * - `sshd_4148`: OpenSSH serves a connection as this one until somebody gets in, so there is one
 *   for each connection, whoever it is that knocks;
 * - `DWM-3` and `UMFD-3`: they draw the desktop of a session;
 * - `WinRM VA_3_ANDES_maria`: what `ANDES\maria` works as when she comes in through JEA.
 */
const SESSION_ACCOUNT = /^(?:(dwm-|umfd-|sshd_)\d+|(winrm va_)\d+(_.+))$/i;

export interface SessionAccount {
  /** The name as far as the number: `sshd_`. */
  before: string;
  /** What comes after it, which is whose the session is; empty when it is nobody's. */
  after: string;
}

/** The parts of the name that are the same in every session; undefined for any other account. */
export function sessionAccount(name: string): SessionAccount | undefined {
  const found = SESSION_ACCOUNT.exec(name.trim());
  if (found === null) return undefined;
  return { before: found[1] ?? found[2] ?? '', after: found[3] ?? '' };
}

/** One of the accounts of every machine, one of a session of nobody, or that of a machine. */
export function isSharedAccount(name: string): boolean {
  const account = name.trim().toLowerCase();
  return (
    SHARED_ACCOUNTS.has(account) || sessionAccount(account)?.after === '' || account.endsWith('$')
  );
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

/** Where an address belongs; only a `public` one is in a country. */
export const ADDRESS_NETWORKS = [
  'public',
  'private',
  'carrier',
  'loopback',
  'link-local',
  'multicast',
  'documentation',
  'reserved',
] as const;
export const addressNetworkSchema = z.enum(ADDRESS_NETWORKS);
export type AddressNetwork = z.infer<typeof addressNetworkSchema>;

export const addressFactsSchema = z.object({
  network: addressNetworkSchema,
  /** ISO 3166-1; null when it is not known, or the server has no database of countries. */
  country: z
    .string()
    .regex(/^[A-Z]{2}$/)
    .nullable(),
});
export type AddressFacts = z.infer<typeof addressFactsSchema>;

/** Where the countries come from. Whoever shows one has to say it (S28-06). */
export const countrySourceSchema = z.object({
  name: z.string(),
  /** Null for a database whose terms Centinela does not know. */
  url: z.url().nullable(),
  builtAt: utcTimestampSchema.nullable(),
});
export type CountrySource = z.infer<typeof countrySourceSchema>;

// ---------------------------------------------------------------------------
// Entities
// ---------------------------------------------------------------------------

const count = z.number().int().min(0);

export const entitySchema = z.object({
  kind: entityKindSchema,
  /** As it was first written. Upper and lower case are the same name. */
  name: z.string().min(1),
  importance: importanceSchema,
  owner: z.string().nullable(),
  note: z.string().nullable(),
  /** Whether an analyst said something of it. */
  stated: z.boolean(),
  /**
   * Since when Centinela knows it, and when it last had something of it (to the hour), by the
   * clock of the server and not by what a log says. Null: it has never been seen. An account is
   * seen when it gets in; one that only fails may not exist.
   */
  knownSince: utcTimestampSchema.nullable(),
  lastSeenAt: utcTimestampSchema.nullable(),
  /** Known for less than a week, by an inventory that is older than that. */
  isNew: z.boolean(),
  points: count,
  risk: levelSchema.nullable(),
  /** Its open alerts of the last `RISK_DAYS`, and when the last one matched. */
  openAlerts: count,
  lastAlertAt: utcTimestampSchema.nullable(),
  /** Of what rule is the alert that adds most. */
  topRule: z.string().nullable(),
  /** Of an address. */
  address: addressFactsSchema.nullable(),
});
export type Entity = z.infer<typeof entitySchema>;

/** One rule in the sum: it counts once, with the alert that adds most. */
export const riskReasonSchema = z.object({
  ruleId: z.string(),
  ruleTitle: z.string(),
  level: levelSchema,
  /** How many open alerts of it there are, and when the last one matched, by the clock of the server. */
  alerts: count,
  lastSeen: utcTimestampSchema,
  /** Before the importance. */
  points: count,
});
export type RiskReason = z.infer<typeof riskReasonSchema>;

/** A name that goes in a path: `/api/entities/user/ANDES%5Cmaria`. */
export const entityParamsSchema = z
  .object({
    kind: entityKindSchema,
    name: z
      .string()
      .trim()
      .min(1)
      .max(MAX_ENTITY_NAME_LENGTH)
      .refine(isStorable, 'has a character that cannot be stored'),
  })
  .refine(({ kind, name }) => kind !== 'address' || ipAddressSchema.safeParse(name).success, {
    message: 'must be an IP address',
    path: ['name'],
  });
export type EntityParams = z.infer<typeof entityParamsSchema>;

export const MAX_LISTED_ENTITIES = 200;
/** Open alerts that come with the detail of one. */
export const MAX_ENTITY_ALERTS = 100;

export const entitiesQuerySchema = z.object({
  /** Machines, people or addresses. */
  kind: entityKindSchema.default('host'),
  /** Part of the name, the owner or the note. */
  q: z.string().trim().max(200).refine(isStorable).optional(),
  /** `risk`: with open alerts that add something; `all`: the whole inventory too. */
  show: z.enum(['risk', 'all']).default('risk'),
  /** How many to leave out at the beginning. */
  offset: z.coerce.number().int().min(0).max(1_000_000).default(0),
  /** The most that one answer has. */
  limit: z.coerce.number().int().min(1).max(MAX_LISTED_ENTITIES).default(50),
});
export type EntitiesQuery = z.infer<typeof entitiesQuerySchema>;

export const entityListSchema = z.object({
  /** Those with more points first, and then by name. */
  items: z.array(entitySchema),
  /** How many there are, and how many of each kind have points. */
  total: count,
  atRisk: z.object({ host: count, user: count, address: count }),
  /** The host that has brought so many names that no more are noted from it, if there is one. */
  full: z.string().nullable(),
  countries: countrySourceSchema.nullable(),
});
export type EntityList = z.infer<typeof entityListSchema>;

export const entityDetailSchema = z.object({
  entity: entitySchema,
  /** What the sum is made of, those that add most first. */
  reasons: z.array(riskReasonSchema),
  /** The alerts that are counted, the newest ones first. */
  alerts: z.array(alertSchema).max(MAX_ENTITY_ALERTS),
  countries: countrySourceSchema.nullable(),
  /** The lists of threat indicators that have it now (S27), when it is an address. */
  threats: z.array(knownThreatSchema).default([]),
});
export type EntityDetail = z.infer<typeof entityDetailSchema>;

const textOrNothing = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .refine(isStorable, 'has a character that cannot be stored')
    .transform((text) => (text === '' ? null : text))
    .nullable();

const ownerSchema = textOrNothing(MAX_ENTITY_OWNER_LENGTH);
const noteSchema = textOrNothing(MAX_ENTITY_NOTE_LENGTH);

export const entityPatchBodySchema = z
  .strictObject({
    importance: importanceSchema.optional(),
    owner: ownerSchema.optional(),
    note: noteSchema.optional(),
  })
  .refine(
    ({ importance, owner, note }) =>
      importance !== undefined || owner !== undefined || note !== undefined,
    { message: 'says nothing to change' },
  );
export type EntityPatchBody = z.input<typeof entityPatchBodySchema>;

// ---------------------------------------------------------------------------
// The inventory as a file
// ---------------------------------------------------------------------------

/** Names that an analyst can say something of. */
export const MAX_STATED_ENTITIES = 20_000;
export const MAX_INVENTORY_LENGTH = 2_000_000;

export const inventoryBodySchema = z.strictObject({
  /** CSV with a row of titles. */
  text: z.string().min(1).max(MAX_INVENTORY_LENGTH),
  /** False: only says what it would do. */
  apply: z.boolean(),
});
export type InventoryBody = z.infer<typeof inventoryBodySchema>;

export const INVENTORY_PROBLEMS = [
  'no-titles',
  'no-name',
  'kind',
  'address',
  'shared',
  'importance',
  'long',
  'character',
  'repeated',
  'quote',
] as const;
export const inventoryProblemSchema = z.object({
  /** Of the file, from 1. */
  line: z.number().int().min(1),
  code: z.enum(INVENTORY_PROBLEMS),
  /** What is written there, cut. */
  value: z.string(),
});
export type InventoryProblem = z.infer<typeof inventoryProblemSchema>;

export const MAX_INVENTORY_PROBLEMS = 50;

export const inventoryResultSchema = z.object({
  /** The rows that can be used: new names, names with something different, and the same. */
  added: count,
  changed: count,
  same: count,
  /** Rows that cannot be used, and the first of them. With one, nothing is applied. */
  wrong: count,
  problems: z.array(inventoryProblemSchema).max(MAX_INVENTORY_PROBLEMS),
  applied: z.boolean(),
});
export type InventoryResult = z.infer<typeof inventoryResultSchema>;
