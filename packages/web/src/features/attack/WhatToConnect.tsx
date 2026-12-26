/**
 * What to connect (S29): the logs that rules wait for, with what each would let them see. First
 * what is missing in the hosts that already send, since that is a setting away, and then what
 * nobody sends. A log that arrives with nearly everything that rules look at is only named, with
 * what it lacks: a server without ClamAV has nothing to fix.
 */
import type { CoverageResponse, FeedCoverage, LogSource } from '@centinela/shared';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button } from '../../components/ui/Button';
import { Panel } from '../../components/ui/Panel';
import { useFormat } from '../../lib/format';
import { usePhone } from '../../lib/media';

/** Where each is connected, and what there is to do there: a host that sends is on the list. */
function placeOf(feed: FeedCoverage): {
  to: string;
  label: 'connectors' | 'hosts' | 'add' | 'lists';
} {
  if (feed.feed === 'm365') return { to: '/connectors', label: 'connectors' };
  if (feed.feed === 'threat_lists') return { to: '/threats', label: 'lists' };
  return { to: '/hosts', label: isInReach(feed) ? 'hosts' : 'add' };
}

/** Somebody sends it, or sends others of the same system. */
const isInReach = ({ arrives, machines }: FeedCoverage) => arrives || machines.without > 0;

/** The part of its rules that have logs, for a feed that arrives to need nothing. */
const NEARLY_ALL = 0.9;
/** How many logs are named of those that do not arrive. */
const NAMED = 3;
/** How many feeds are there before asking for the others: the matrix is under them. */
const AT_FIRST = { desktop: 4, phone: 2 } as const;

const isNearlyWhole = ({ arrives, rules, waiting }: FeedCoverage) =>
  arrives && rules - waiting >= NEARLY_ALL * rules;

/** `process_creation`, `security`: what tells a log from the others of its feed. */
const logName = ({ category, service, product }: LogSource) => category ?? service ?? product ?? '';

export function WhatToConnect({ coverage }: { coverage: CoverageResponse }) {
  const { t } = useTranslation();
  const format = useFormat();
  const phone = usePhone();
  const listId = useId();
  const [open, setOpen] = useState(false);
  const { rules, feeds, unknown } = coverage;
  const whole = feeds.filter(isNearlyWhole);
  const others = feeds.filter((feed) => !isNearlyWhole(feed));
  const ordered = [...others.filter(isInReach), ...others.filter((feed) => !isInReach(feed))];
  const atFirst = AT_FIRST[phone ? 'phone' : 'desktop'];
  // One more is as short as the button that would say so.
  const folds = ordered.length > atFirst + 1;
  const shown = folds && !open ? ordered.slice(0, atFirst) : ordered;
  const hidden = ordered.length - atFirst;
  return (
    <Panel
      title={t('attack.connect.title')}
      aside={t('attack.connect.ready', {
        value: format.number(rules.enabled - rules.waiting),
        total: format.number(rules.enabled),
      })}
      className="mb-4"
    >
      {rules.waiting === 0 ? <p className="text-fg">{t('attack.connect.nothing')}</p> : null}
      {shown.length > 0 ? (
        <ul id={listId} className="grid grid-cols-1 gap-x-10 gap-y-4 lg:grid-cols-2">
          {shown.map((feed) => (
            <FeedItem key={feed.feed} feed={feed} />
          ))}
        </ul>
      ) : null}
      {folds ? (
        <Button
          variant="secondary"
          aria-expanded={open}
          aria-controls={listId}
          className="mt-4 self-start"
          onClick={() => setOpen(!open)}
        >
          {open
            ? t('attack.connect.less')
            : t('attack.connect.more', { value: format.number(hidden) })}
        </Button>
      ) : null}
      {whole.length > 0 && rules.waiting > 0 ? <Whole feeds={whole} /> : null}
      {unknown > 0 ? (
        <p className="mt-3 text-small text-muted">
          {t('attack.connect.unknown', { count: unknown, value: format.number(unknown) })}
        </p>
      ) : null}
    </Panel>
  );
}

function FeedItem({ feed }: { feed: FeedCoverage }) {
  const { t } = useTranslation();
  const format = useFormat();
  const place = placeOf(feed);
  const rules = t('attack.connect.rules', {
    count: feed.waiting,
    value: format.number(feed.waiting),
  });
  return (
    <li data-feed={feed.feed} className="min-w-0">
      <h3 className="font-bold text-fg">{t(`feeds.${feed.feed}.name`)}</h3>
      <p className="mt-0.5 text-small text-muted">{t(`feeds.${feed.feed}.what`)}</p>
      <p className="mt-1 text-fg">
        {feed.techniques === 0
          ? t('attack.connect.gain', { rules })
          : t('attack.connect.gains', {
              rules,
              techniques: t('attack.connect.techniques', {
                count: feed.techniques,
                value: format.number(feed.techniques),
              }),
            })}
      </p>
      <p className="mt-0.5 text-small text-muted">
        <Arrives feed={feed} />{' '}
        <Link
          to={place.to}
          className="whitespace-nowrap text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
        >
          {t(`attack.connect.go.${place.label}`)}
        </Link>
      </p>
    </li>
  );
}

/** Who sends it and who does not, and what it lacks when it arrives. */
function Arrives({ feed }: { feed: FeedCoverage }) {
  const { t } = useTranslation();
  const format = useFormat();
  const lacks = useLacks();
  const { arrives, machines, missing } = feed;
  const { sending, without } = machines;
  const said: string[] = [];
  if (sending > 0) {
    said.push(t('attack.connect.sending', { count: sending, value: format.number(sending) }));
  } else if (arrives) said.push(t('attack.connect.uploaded'));
  if (without > 0) {
    said.push(t('attack.connect.without', { count: without, value: format.number(without) }));
  } else if (!arrives) said.push(t('attack.connect.absent'));
  if (arrives) said.push(t('attack.connect.lacks', { logs: lacks(missing) }));
  return <>{said.join(' ')}</>;
}

/** The feeds that need nothing, each with the few logs that it lacks. */
function Whole({ feeds }: { feeds: readonly FeedCoverage[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  const lacks = useLacks();
  const names = feeds.map(({ feed, missing }) => {
    const name = t(`feeds.${feed}.name`);
    return missing.length === 0 ? name : t('attack.connect.but', { name, logs: lacks(missing) });
  });
  return (
    <p className="mt-4 border-t border-line pt-3 text-small text-muted">
      {t('attack.connect.whole', { feeds: joined(format.list(names)) })}
    </p>
  );
}

const joined = (parts: ReturnType<ReturnType<typeof useFormat>['list']>) =>
  parts.map(({ value }) => value).join('');

/** "clamav, guacamole and 2 more": the first are what more rules look at. */
function useLacks() {
  const { t } = useTranslation();
  const format = useFormat();
  return (missing: FeedCoverage['missing']): string => {
    const named = missing.slice(0, NAMED).map(({ logsource }) => logName(logsource));
    const rest = missing.length - named.length;
    if (rest > 0) named.push(t('attack.connect.rest', { value: format.number(rest) }));
    return joined(format.list(named));
  };
}
