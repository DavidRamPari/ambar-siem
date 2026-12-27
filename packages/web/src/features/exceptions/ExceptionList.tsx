/**
 * Exceptions as they are read (S26): what each one leaves out, why, until when and how much it
 * has left out, with the two things that can be done to it. What it looks for is not edited:
 * another one is written, and the old one says what there was.
 */
import {
  MAX_EVERY_RULE_DAYS,
  type ExceptionCondition,
  type RuleException,
} from '@centinela/shared';
import { BellOff } from 'lucide-react';
import { Fragment, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button } from '../../components/ui/Button';
import { SelectField } from '../../components/ui/Fields';
import { useToasts } from '../../components/ui/toast-context';
import { describeError } from '../../lib/error-text';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { Can } from '../auth/access';
import { useChangeException, useEndException } from './hooks';
import { useTitles } from '../rules/titles';

const DAY_MS = 24 * 60 * 60 * 1000;
/** Near enough to its end to say so. */
const SOON_MS = 14 * DAY_MS;
const endsSoon = (until: string, now = Date.now()) => Date.parse(until) - now < SOON_MS;

const RENEW_DAYS = [30, 90, 365] as const;

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

export function ExceptionList({
  items,
  label,
  /** On the page of a rule its name is already there. */
  ofRule = false,
}: {
  items: readonly RuleException[];
  label: string;
  ofRule?: boolean;
}) {
  return (
    <div className="@container">
      <ul aria-label={label} className="flex flex-col divide-y divide-line">
        {items.map((exception) => (
          <ExceptionItem key={exception.id} exception={exception} ofRule={ofRule} />
        ))}
      </ul>
    </div>
  );
}

/** "source.ip is in the network 10.0.0.0/24 or 10.1.0.0/24" */
export function Conditions({ conditions }: { conditions: readonly ExceptionCondition[] }) {
  const { t } = useTranslation();
  return (
    <ul className="flex flex-col gap-1">
      {conditions.map(({ field, kind, values }, index) => (
        <li key={index} className="min-w-0">
          <span className="font-mono text-small font-semibold break-all text-fg">{field}</span>{' '}
          <span className="text-muted">{t(`alertDetail.why.kinds.${kind}`)}</span>{' '}
          {values.map((value, i) => (
            <Fragment key={i}>
              {i > 0 ? <span className="text-muted"> {t('exceptions.list.or')} </span> : null}
              <span className="font-mono text-small break-all whitespace-pre-wrap text-fg">
                {value}
              </span>
            </Fragment>
          ))}
        </li>
      ))}
    </ul>
  );
}

function ExceptionItem({ exception, ofRule }: { exception: RuleException; ofRule: boolean }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  const { ruleId, ruleTitle, conditions, reason, createdBy, createdAt, state } = exception;
  const { leftOut, lastLeftOut } = exception;
  return (
    <li className="grid grid-cols-1 gap-x-6 gap-y-3 py-3.5 first:pt-0 last:pb-0 @3xl:grid-cols-[minmax(0,1fr)_auto]">
      <div className="flex min-w-0 flex-col gap-2">
        {ruleId === null ? (
          <p className="flex items-center gap-2 font-bold text-fg">
            <BellOff aria-hidden="true" strokeWidth={1.8} className="size-4 shrink-0 text-warn" />
            {t('exceptions.list.everyRule')}
          </p>
        ) : ofRule ? null : (
          <p className="min-w-0 font-bold">
            <Link to={`/rules/${ruleId}`} className={LINK}>
              {ruleTitle === null ? ruleId : titles.ofAlert({ ruleId, ruleTitle })}
            </Link>
          </p>
        )}
        <Conditions conditions={conditions} />
        <p className="max-w-prose break-words text-fg">{reason}</p>
        <p className="text-small text-muted">
          {lastLeftOut === null
            ? t('exceptions.list.leftNothing')
            : t('exceptions.list.leftOut', {
                count: leftOut,
                value: format.number(leftOut),
                when: format.relative(lastLeftOut),
              })}{' '}
          {t('exceptions.list.made', { who: createdBy, date: format.date(createdAt) })}{' '}
          <End exception={exception} />
        </p>
      </div>
      <Can role="analyst">{state === 'ended' ? null : <Actions exception={exception} />}</Can>
    </li>
  );
}

/** When it ends, or how it ended. */
function End({ exception: { state, until, endedBy, endedAt } }: { exception: RuleException }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (state === 'ended') {
    return t('exceptions.list.ended', { who: endedBy ?? '', date: format.date(endedAt ?? until) });
  }
  if (state === 'expired') return t('exceptions.list.expired', { date: format.date(until) });
  return endsSoon(until) ? (
    <span className="font-semibold text-fg">
      {t('exceptions.list.untilSoon', { when: format.relative(until) })}
    </span>
  ) : (
    t('exceptions.list.until', { date: format.date(until) })
  );
}

function Actions({ exception }: { exception: RuleException }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const [asking, setAsking] = useState<'renew' | 'end' | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const before = useRef(asking);
  // What was pressed is gone, so the focus goes to what took its place.
  useEffect(() => {
    if (before.current !== asking) {
      box.current?.querySelector<HTMLElement>('select, button')?.focus();
    }
    before.current = asking;
  }, [asking]);
  const [days, setDays] = useState('90');
  const change = useChangeException(exception.id);
  const end = useEndException(exception.id);
  const flight = useSingleFlight();
  const format = useFormat();
  const failed = (error: unknown) =>
    push({
      tone: 'error',
      title: t('exceptions.list.failed'),
      description: describeError(t, error).action,
    });

  if (asking === 'renew') {
    return (
      <div ref={box} className="flex flex-wrap items-center gap-2 @3xl:col-span-2">
        <SelectField
          hideLabel
          label={t('exceptions.list.renewFor')}
          value={days}
          onChange={(event) => setDays(event.target.value)}
          options={RENEW_DAYS.filter(
            (value) => exception.ruleId !== null || value <= MAX_EVERY_RULE_DAYS,
          ).map((value) => ({
            value: String(value),
            label: t('exceptions.list.fromNow', { span: t(`exceptions.days.${value}`) }),
          }))}
        />
        <Button
          loading={flight.busy}
          onClick={() =>
            flight.run(() =>
              change.mutateAsync(
                { days: Number(days) },
                {
                  onSuccess: ({ until }) => {
                    setAsking(null);
                    push({
                      title: t('exceptions.list.renewed'),
                      description: t('exceptions.new.createdUntil', { date: format.date(until) }),
                    });
                  },
                  onError: failed,
                },
              ),
            )
          }
        >
          {t('exceptions.list.renew')}
        </Button>
        <Button variant="quiet" onClick={() => setAsking(null)}>
          {t('exceptions.new.cancel')}
        </Button>
      </div>
    );
  }
  if (asking === 'end') {
    return (
      <div
        ref={box}
        role="group"
        aria-labelledby={`${exception.id}-end`}
        className="flex flex-col gap-2 @3xl:col-span-2"
      >
        <p id={`${exception.id}-end`} className="text-fg">
          {t(
            exception.ruleId === null
              ? 'exceptions.list.endQuestionEvery'
              : 'exceptions.list.endQuestion',
          )}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="danger"
            loading={flight.busy}
            onClick={() =>
              flight.run(() =>
                end.mutateAsync(undefined, {
                  onSuccess: () => push({ title: t('exceptions.list.endedToast') }),
                  onError: failed,
                }),
              )
            }
          >
            {t('exceptions.list.endYes')}
          </Button>
          <Button variant="quiet" onClick={() => setAsking(null)}>
            {t('exceptions.new.cancel')}
          </Button>
        </div>
      </div>
    );
  }
  return (
    <div ref={box} className="flex flex-wrap gap-2">
      <Button size="sm" onClick={() => setAsking('renew')}>
        {t(exception.state === 'expired' ? 'exceptions.list.putBack' : 'exceptions.list.renew')}
      </Button>
      <Button size="sm" onClick={() => setAsking('end')}>
        {t('exceptions.list.end')}
      </Button>
    </div>
  );
}
