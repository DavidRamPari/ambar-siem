/**
 * The addresses, users and hosts that an alert names (ARCHITECTURE §7). Whoever tries passwords
 * chooses the names and their order, so an alert holds a hundred of each kind and says when there
 * were more (S55). The ones that the inventory knows are kept first, those that matter most before
 * the others: of the names that somebody tried, they are the ones that may have been guessed, and
 * the risk and the filters go by what the alert names.
 */
import {
  DEFAULT_TENANT_ID,
  IMPORTANCES,
  MAX_ALERT_NAMES,
  NAMED_IN_ALERTS,
  type Entities,
  type EntityKind,
  type Importance,
  type NamedInAlerts,
} from '@centinela/shared';
import type { PoolClient } from 'pg';

const KIND: Readonly<Record<NamedInAlerts, EntityKind>> = {
  ips: 'address',
  users: 'user',
  hosts: 'host',
};

/** The names of one alert while it changes, in the order in which they came. */
export interface AlertNames extends Readonly<Record<NamedInAlerts, Set<string>>> {
  /** The kinds of which some had been left out before. */
  readonly more: ReadonlySet<NamedInAlerts>;
}

export const namesOf = ({ ips, users, hosts, more = [] }: Entities): AlertNames => ({
  ips: new Set(ips),
  users: new Set(users),
  hosts: new Set(hosts),
  more: new Set(more),
});

export function addNames(names: AlertNames, entities: Entities): void {
  for (const list of NAMED_IN_ALERTS) for (const name of entities[list]) names[list].add(name);
}

/** `key` is what PostgreSQL makes of a name (`db/entity-directory.ts`). */
const KNOWN = `
SELECT n.list, n.name, e.importance
  FROM unnest($2::text[], $3::text[], $4::text[]) AS n(list, kind, name)
  JOIN entities e ON e.tenant_id = $1 AND e.kind = n.kind AND e.key = lower(n.name)`;

interface KnownRow {
  list: NamedInAlerts;
  name: string;
  importance: Importance;
}

/** How much the inventory says that each name matters; what it does not know is not there. */
async function weigh(
  client: PoolClient,
  names: Readonly<Record<NamedInAlerts, ReadonlySet<string>>>,
): Promise<Record<NamedInAlerts, Map<string, number>>> {
  const all = NAMED_IN_ALERTS.flatMap((list) => [...names[list]].map((name) => ({ list, name })));
  const { rows } = await client.query<KnownRow>(KNOWN, [
    DEFAULT_TENANT_ID,
    all.map(({ list }) => list),
    all.map(({ list }) => KIND[list]),
    all.map(({ name }) => name),
  ]);
  const weights = { ips: new Map(), users: new Map(), hosts: new Map() } satisfies Record<
    NamedInAlerts,
    Map<string, number>
  >;
  for (const { list, name, importance } of rows) {
    weights[list].set(name, IMPORTANCES.indexOf(importance) + 1);
  }
  return weights;
}

/** What each of the alerts holds. The inventory is only asked when one has too many. */
export async function namesToKeep(
  client: PoolClient,
  alerts: readonly AlertNames[],
): Promise<Entities[]> {
  const crowded = { ips: new Set<string>(), users: new Set<string>(), hosts: new Set<string>() };
  for (const names of alerts) {
    for (const list of NAMED_IN_ALERTS) {
      if (names[list].size <= MAX_ALERT_NAMES) continue;
      for (const name of names[list]) crowded[list].add(name);
    }
  }
  const isCrowded = NAMED_IN_ALERTS.some((list) => crowded[list].size > 0);
  const weights = isCrowded ? await weigh(client, crowded) : undefined;
  return alerts.map((names) => {
    const held = (list: NamedInAlerts): string[] => {
      const all = [...names[list]];
      if (all.length <= MAX_ALERT_NAMES) return all;
      const weight = (name: string) => weights?.[list].get(name) ?? 0;
      return all.sort((a, b) => weight(b) - weight(a)).slice(0, MAX_ALERT_NAMES);
    };
    const more = NAMED_IN_ALERTS.filter(
      (list) => names.more.has(list) || names[list].size > MAX_ALERT_NAMES,
    );
    return {
      ips: held('ips'),
      users: held('users'),
      hosts: held('hosts'),
      ...(more.length > 0 && { more }),
    };
  });
}
