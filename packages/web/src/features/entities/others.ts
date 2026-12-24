import { isSharedAccount, type Alert, type Entity, type EntityKind } from '@centinela/shared';

export interface OtherEntity {
  kind: EntityKind;
  name: string;
  /** In how many of the alerts it is. */
  alerts: number;
}

/** An alert that names more than this says little of each one: somebody tried a list. */
const MOST_NAMES = 10;
const MOST_SHOWN = 8;

/** Whoever is in the alerts of `entity`, those that are in more of them first. */
export function othersIn(
  alerts: readonly Alert[],
  entity: Pick<Entity, 'kind' | 'name'>,
): OtherEntity[] {
  const found = new Map<string, OtherEntity>();
  const idOf = (kind: EntityKind, name: string) => `${kind} ${name.toLowerCase()}`;
  const own = idOf(entity.kind, entity.name);
  for (const { host, entities } of alerts) {
    const named: Array<readonly [EntityKind, readonly string[]]> = [
      ['host', host === null ? entities.hosts : [host, ...entities.hosts]],
      ['user', entities.users.filter((name) => !isSharedAccount(name))],
      ['address', entities.ips],
    ];
    for (const [kind, all] of named) {
      const names = new Map(all.map((name) => [idOf(kind, name), name]));
      if (names.size > MOST_NAMES) continue;
      for (const [id, name] of names) {
        if (id === own) continue;
        const other = found.get(id) ?? { kind, name, alerts: 0 };
        other.alerts += 1;
        found.set(id, other);
      }
    }
  }
  return [...found.values()]
    .sort((a, b) => b.alerts - a.alerts || a.name.localeCompare(b.name))
    .slice(0, MOST_SHOWN);
}
