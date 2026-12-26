/**
 * The hosts, users or addresses that an alert names (S28), each with what is worth knowing of
 * it: how much it matters, whether it is new, its points, where an address is. The name goes to
 * its page. The names that somebody only tried go together, after the others: a list of a
 * hundred of them says one thing. Names come from the logs: they render as text.
 */
import type { Entity, EntityKind } from '@centinela/shared';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button } from '../../components/ui/Button';
import { CopyButton } from '../../components/ui/CopyButton';
import { None } from '../../components/ui/None';
import { useFormat } from '../../lib/format';
import { entityPath, eventsPath } from './links';
import { AddressPlace, EntityTags, RiskPoints } from './parts';

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';
/** In sight; the rest wait for a click. */
const ROWS = 6;

interface Named {
  /** As the alert writes it. */
  name: string;
  /** Undefined for an account that every machine has: nothing is said of it. */
  entity: Entity | undefined;
}

/** A name that nobody has seen get in, and of which nobody has said anything. */
const onlyTried = ({ entity }: Named): boolean =>
  entity?.kind === 'user' && entity.knownSince === null && !entity.stated;

export function NamesOf({
  kind,
  names,
  about,
  display = (name) => name,
  says,
}: {
  kind: EntityKind;
  names: readonly string[];
  about: readonly Entity[];
  display?: (name: string) => string;
  /** What else there is to say of one, in a few words. */
  says?: (name: string) => string | undefined;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const [all, setAll] = useState(false);
  if (names.length === 0) return <None feminine={kind === 'address'} />;

  const known = new Map(
    about
      .filter((entity) => entity.kind === kind)
      .map((entity) => [entity.name.toLowerCase(), entity]),
  );
  // One name written in two ways is one entity.
  const written = new Map(names.map((name) => [name.toLowerCase(), name]));
  const named = [...written].map(([key, name]): Named => ({ name, entity: known.get(key) }));
  const tried = named.filter(onlyTried);
  const rows = named
    .filter((one) => !onlyTried(one))
    .sort((a, b) => (b.entity?.points ?? 0) - (a.entity?.points ?? 0));
  const shown = all ? rows : rows.slice(0, ROWS);

  const nameOf = ({ name, entity }: Named) => (
    <Link
      to={entity ? entityPath(kind, name) : eventsPath(kind, name)}
      className={`[overflow-wrap:anywhere] ${kind === 'user' ? '' : 'font-mono'} ${LINK}`}
    >
      {display(name)}
    </Link>
  );
  return (
    <div className="flex flex-col items-start gap-y-1.5">
      {shown.length > 0 ? (
        <ul className="flex flex-col gap-y-1">
          {shown.map((one) => (
            <li key={one.name} className="flex min-w-0 flex-wrap items-center gap-x-2.5">
              {nameOf(one)}
              {one.entity ? <Facts entity={one.entity} /> : null}
              {says?.(one.name) ? (
                <span className="text-small text-muted">{says(one.name)}</span>
              ) : null}
              <CopyButton value={display(one.name)} />
            </li>
          ))}
        </ul>
      ) : null}
      {rows.length > shown.length ? (
        <Button size="sm" onClick={() => setAll(true)}>
          {t('entities.showMore', { value: format.number(rows.length - shown.length) })}
        </Button>
      ) : null}
      {tried.length > 0 ? (
        <div>
          <ul className="flex flex-wrap gap-x-3">
            {tried.map((one) => (
              <li key={one.name}>{nameOf(one)}</li>
            ))}
          </ul>
          <p className="text-small text-muted">{t('entities.neverIn', { count: tried.length })}</p>
        </div>
      ) : null}
    </div>
  );
}

/** What is worth knowing of it, in a line. */
function Facts({ entity }: { entity: Entity }) {
  return (
    <>
      <EntityTags entity={entity} />
      {entity.address ? (
        <span className="text-small text-muted">
          <AddressPlace address={entity.address} />
        </span>
      ) : null}
      {entity.risk ? (
        <span className="text-small">
          <RiskPoints points={entity.points} risk={entity.risk} />
        </span>
      ) : null}
    </>
  );
}
