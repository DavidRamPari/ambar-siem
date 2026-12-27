/**
 * What a rule would find, before it is saved: in the events of the last days, in the event that
 * it begins with or in a line that somebody pastes. When it finds nothing, the event that comes
 * closest says which part is not met.
 *
 * What the events say is attacker-controlled: it is written as text.
 */
import {
  SOURCE_TYPES,
  type NormalizedEvent,
  type RuleTry,
  type RuleTryBody,
  type SourceType,
  type TriedEvent,
  type TriedPart,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { Ban, Check, CircleAlert, FlaskConical, X } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ApiError } from '../../../api/client';
import { Button } from '../../../components/ui/Button';
import { Segmented, SelectField, TextArea } from '../../../components/ui/Fields';
import { Panel } from '../../../components/ui/Panel';
import { ErrorState } from '../../../components/ui/States';
import { useFormat } from '../../../lib/format';
import { useRefusal } from '../../../lib/refusal';
import { eventGist } from '../../events/gist';
import { useTryRule } from './hooks';

type Kind = RuleTryBody['with']['kind'];

export function TryRule({
  source,
  id,
  event,
  ready,
}: {
  source: string;
  id: string | undefined;
  /** The event that the rule was begun with. */
  event: string | undefined;
  /** The text has no errors that matter here. */
  ready: boolean;
}) {
  const { t } = useTranslation();
  const trial = useTryRule();
  const [kind, setKind] = useState<Kind>(event === undefined ? 'recent' : 'event');
  const [log, setLog] = useState<SourceType>('linux_auth');
  const [line, setLine] = useState('');
  const [asked, setAsked] = useState(false);
  const kinds: Kind[] = [...(event === undefined ? [] : (['event'] as const)), 'recent', 'line'];
  const missing = kind === 'line' && line.trim() === '';

  function run() {
    setAsked(true);
    if (missing) return;
    const chosen: RuleTryBody['with'] =
      kind === 'line'
        ? { kind, source: log, text: line }
        : kind === 'event' && event !== undefined
          ? { kind, id: event }
          : { kind: 'recent' };
    trial.mutate({ source, ...(id === undefined ? {} : { id }), with: chosen });
  }

  const tried = trial.variables;
  return (
    <Panel title={t('ruleEditor.try.title')} aside={t('ruleEditor.try.hint')}>
      <div className="flex flex-col gap-4">
        <div className="flex flex-wrap items-end gap-3">
          <Segmented
            label={t('ruleEditor.try.with')}
            showLabel={false}
            options={kinds.map((value) => ({ value, label: t(`ruleEditor.try.${value}`) }))}
            value={kind}
            onChange={(next) => {
              setKind(next);
              setAsked(false);
              trial.reset();
            }}
            className="max-w-full"
          />
          <Button
            icon={FlaskConical}
            loading={trial.isPending}
            disabled={!ready}
            onClick={run}
            aria-describedby={ready ? undefined : 'try-needs'}
          >
            {t('ruleEditor.try.run')}
          </Button>
          {ready ? null : (
            <p id="try-needs" className="self-center text-small text-muted">
              {t('ruleEditor.try.needsFine')}
            </p>
          )}
        </div>
        {kind === 'line' ? (
          <div className="grid gap-3 sm:grid-cols-[14rem_minmax(0,1fr)]">
            <SelectField
              label={t('ruleEditor.try.source')}
              value={log}
              onChange={(e) => setLog(SOURCE_TYPES.find((one) => one === e.target.value) ?? log)}
              options={SOURCE_TYPES.map((value) => ({ value, label: t(`sources.${value}`) }))}
            />
            <div>
              <TextArea
                mono
                rows={3}
                label={t('ruleEditor.try.lineText')}
                value={line}
                spellCheck={false}
                aria-invalid={(asked && missing) || undefined}
                onChange={(e) => setLine(e.target.value)}
              />
              {asked && missing ? (
                <p role="alert" className="mt-1 text-small text-danger">
                  {t('ruleEditor.try.needsLine')}
                </p>
              ) : null}
            </div>
          </div>
        ) : null}
        <div aria-live="polite" aria-busy={trial.isPending} className="empty:-mt-4">
          {trial.isPending ? (
            <p className="text-muted">
              {tried?.with.kind === 'recent' ? t('ruleEditor.try.running') : t('common.loading')}
            </p>
          ) : trial.isError ? (
            <Failed error={trial.error} source={log} />
          ) : trial.data && tried ? (
            <div className="flex flex-col gap-3">
              {tried.source === source ? null : (
                <p className="flex items-start gap-2 text-small text-fg">
                  <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn" />
                  {t('ruleEditor.try.stale')}
                </p>
              )}
              <Result tried={trial.data} kind={tried.with.kind} />
            </div>
          ) : null}
        </div>
      </div>
    </Panel>
  );
}

function Failed({ error, source }: { error: unknown; source: SourceType }) {
  const { t } = useTranslation();
  const refusal = useRefusal();
  if (error instanceof ApiError) {
    if (error.status === 404) return <p className="text-fg">{t('ruleEditor.try.gone')}</p>;
    const unread = error.problem?.errors?.find(({ path }) => path === 'with.text');
    if (unread !== undefined) {
      const reason = refusal(unread.message);
      return (
        <p className="[overflow-wrap:anywhere] text-fg">
          {t('ruleEditor.try.unread', { source: t(`sources.${source}`), reason })}
        </p>
      );
    }
  }
  return <ErrorState error={error} />;
}

function Result({ tried, kind }: { tried: RuleTry; kind: Kind }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { hours, matched, times, examples } = tried;
  if (kind !== 'recent') {
    const [only] = examples;
    if (only === undefined || (only.parts.length === 0 && !only.otherLogs)) {
      return <p className="max-w-prose text-fg">{t('ruleEditor.try.correlationOne')}</p>;
    }
    return <Tried tried={only} stored={kind === 'event'} />;
  }
  if (hours === null) return <p className="max-w-prose text-fg">{t('ruleEditor.try.noTime')}</p>;
  const when = t(`ruleEditor.try.hours.${hours}`);
  const value = format.number(matched);
  if (matched > 0 && examples.length === 0) {
    return (
      <div className="flex flex-col gap-1.5">
        <p className="font-semibold text-fg">
          {t('ruleEditor.try.triggered', { count: matched, value, hours: when })}
        </p>
        <p className="text-muted">
          {t('ruleEditor.try.triggeredTimes')} {times.map((time) => format.eventTime(time)).join(', ')}
        </p>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-3">
      <p>
        <strong className="font-semibold text-fg">
          {matched > 0
            ? t('ruleEditor.try.found', { count: matched, value, hours: when })
            : t('ruleEditor.try.none', { hours: when })}
        </strong>{' '}
        <span className="text-muted">
          {matched > 0
            ? t('ruleEditor.try.foundLast', { count: matched })
            : t(examples.length > 0 ? 'ruleEditor.try.closest' : 'ruleEditor.try.noClose')}
        </span>
      </p>
      {matched > 0 ? (
        <Found events={examples.map(({ event }) => event)} />
      ) : (
        examples.map((one) => <Tried key={one.event.id} tried={one} stored />)
      )}
    </div>
  );
}

/** Those that the rule takes: what each one is, and where to see the rest of it. */
function Found({ events }: { events: readonly NormalizedEvent[] }) {
  const format = useFormat();
  return (
    <ul className="rounded-control border border-line">
      {events.map((event) => (
        <li key={event.id} className="border-b border-line px-3 py-2 last:border-b-0">
          <p className="flex flex-wrap items-baseline gap-x-3 text-small text-muted">
            <time dateTime={event.ts}>{format.eventTime(event.ts)}</time>
            <span>{event.host}</span>
            <SeeEvent id={event.id} />
          </p>
          <Gist event={event} />
        </li>
      ))}
    </ul>
  );
}

function SeeEvent({ id }: { id: string }) {
  const { t } = useTranslation();
  return (
    <Link
      to={`/events?event=${id}`}
      className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link sm:ml-auto"
    >
      {t('ruleEditor.try.seeEvent')}
    </Link>
  );
}

function Gist({ event }: { event: NormalizedEvent }) {
  return (
    <p className="mt-1 line-clamp-3 font-mono text-small text-fg [overflow-wrap:anywhere]">
      {eventGist(event)}
    </p>
  );
}

/** One event, whether the rule takes it, and what each part of the rule finds in it. */
function Tried({
  tried: { event, matched, otherLogs, parts },
  stored,
}: {
  tried: TriedEvent;
  /** It has a page of its own; a line that somebody pastes does not. */
  stored: boolean;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <article className="rounded-control border border-line px-3 py-2.5">
      <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-small">
        <span
          className={clsx(
            'inline-flex items-baseline gap-1.5 font-semibold',
            matched ? 'text-ok' : 'text-fg',
          )}
        >
          {matched ? (
            <Check aria-hidden="true" strokeWidth={2.5} className="size-3.5 self-center" />
          ) : (
            <X
              aria-hidden="true"
              strokeWidth={2.5}
              className="size-3.5 self-center text-line-strong"
            />
          )}
          {t(matched ? 'ruleEditor.try.matches' : 'ruleEditor.try.doesNot')}
        </span>
        <time dateTime={event.ts} className="text-muted">
          {format.eventTime(event.ts)}
        </time>
        {stored ? (
          <>
            <span className="text-muted">{event.host}</span>
            <SeeEvent id={event.id} />
          </>
        ) : null}
      </p>
      <Gist event={event} />
      {otherLogs ? <p className="mt-2 text-fg">{t('ruleEditor.try.otherLogs')}</p> : null}
      {otherLogs || parts.length === 0 ? null : (
        <ul className="mt-2.5 flex flex-col gap-2.5 border-t border-line pt-2.5">
          {parts.map((part) => (
            <Part key={part.name} part={part} />
          ))}
        </ul>
      )}
    </article>
  );
}

function Part({ part: { name, matched, leavesOut, items } }: { part: TriedPart }) {
  const { t } = useTranslation();
  const said = leavesOut
    ? matched
      ? 'partLeavesOut'
      : 'partLeavesIn'
    : matched
      ? 'partMatches'
      : 'partNot';
  const Icon = leavesOut && matched ? Ban : matched ? Check : X;
  return (
    <li>
      <p className="flex items-baseline gap-1.5 text-small">
        <Icon
          aria-hidden="true"
          strokeWidth={2.5}
          className={clsx(
            'size-3.5 shrink-0 self-center',
            leavesOut && matched ? 'text-warn' : matched ? 'text-ok' : 'text-line-strong',
          )}
        />
        <span>
          <span className="font-mono font-bold text-fg [overflow-wrap:anywhere]">{name}</span>{' '}
          <span className="text-muted">{t(`ruleEditor.try.${said}`)}</span>
        </span>
      </p>
      {/* What it is left out by does not matter when it is not. */}
      {leavesOut && !matched ? null : (
        <ul className="mt-1 flex flex-col gap-0.5 pl-5 text-small">
          {items.map(({ key, matched: met, said: value }, i) => (
            <li key={`${i}:${key}`} className="flex items-baseline gap-1.5">
              {met ? (
                <Check
                  aria-label={t('ruleEditor.try.partMatches')}
                  className="size-3 shrink-0 self-center text-ok"
                />
              ) : (
                <X
                  aria-label={t('ruleEditor.try.partNot')}
                  className="size-3 shrink-0 self-center text-line-strong"
                />
              )}
              <span className="min-w-0 [overflow-wrap:anywhere]">
                <span className="font-mono text-fg">
                  {key === 'keywords' ? t('ruleEditor.try.keywords') : key}
                </span>
                {key === 'keywords' ? null : (
                  <span className="text-muted">
                    {'. '}
                    {value === null ? (
                      t('ruleEditor.try.saysNothing')
                    ) : (
                      <>
                        {t('ruleEditor.try.says')}: <span className="font-mono">{value}</span>
                      </>
                    )}
                  </span>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}
