/**
 * Why the rule raised the alert (S21b): what it looks for, next to what the event says, with
 * the part that matched marked. A rule's title says what it is for, not what it saw: "Curl
 * Usage on Linux" is an update or an attack, and what it downloads is what tells.
 *
 * Everything the event says is attacker-controlled: text in `<mark>` and `<span>`, never HTML.
 */
import type { AlertWhy, CorrelationWhy, MatchReason, SaidPart, SigmaWhy } from '@centinela/shared';
import { clsx } from 'clsx';
import { Fragment } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Breakable } from '../../components/ui/Breakable';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { Panel } from '../../components/ui/Panel';
import { useFormat } from '../../lib/format';

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

export function WhyPanel({
  why,
  eventTime,
}: {
  why: AlertWhy;
  /** When the event of `why` happened, for an alert with several. */
  eventTime?: string | undefined;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <Panel
      title={t('alertDetail.why.title')}
      aside={
        why.type === 'sigma' && eventTime !== undefined ? (
          <Link to={`?event=${why.eventId}`} preventScrollReset className={LINK}>
            {t('alertDetail.why.event', { time: format.eventTime(eventTime) })}
          </Link>
        ) : undefined
      }
    >
      {why.type === 'sigma' ? <Reasons why={why} /> : <Counted why={why} />}
    </Panel>
  );
}

// ---- a rule about one event ------------------------------------------------------------

/** `narrow`: what the event says goes under what the rule looks for, as on a phone. */
export function Reasons({
  why: { reasons, exceptions },
  narrow = false,
}: {
  why: SigmaWhy;
  narrow?: boolean;
}) {
  const { t } = useTranslation();
  if (reasons.length === 0) return <p>{t('alertDetail.why.onlyExceptions')}</p>;
  return (
    <>
      <ul className="flex flex-col">
        {reasons.map((reason, index) => (
          <Reason key={index} reason={reason} narrow={narrow} />
        ))}
      </ul>
      {exceptions ? (
        <p className="mt-3 border-t border-line pt-3 text-small text-muted">
          {t('alertDetail.why.exceptions')}
        </p>
      ) : null}
    </>
  );
}

function Reason({
  reason: { field, from, kind, wanted, encoding, said, read },
  narrow,
}: {
  reason: MatchReason;
  narrow: boolean;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <li
      className={clsx(
        'grid grid-cols-1 gap-x-4 gap-y-1.5 border-t border-line py-2.5 first:border-t-0 first:pt-0 last:pb-0',
        !narrow && 'md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)] md:items-start',
      )}
    >
      <p className="min-w-0 leading-7">
        {field === null ? (
          <span className="font-semibold">{t('alertDetail.why.line')}</span>
        ) : (
          <span className="font-mono text-small font-semibold [overflow-wrap:anywhere]">
            <Breakable text={field} />
          </span>
        )}{' '}
        {from.length === 0 ? null : (
          <span className="text-muted">
            {t('alertDetail.why.from', {
              fields: format
                .list(from)
                .map(({ value }) => value)
                .join(''),
            })}{' '}
          </span>
        )}
        <span className="text-muted">{t(`alertDetail.why.kinds.${kind}`)}</span>{' '}
        <Values values={wanted} />
        {encoding === null ? null : (
          <span className="text-muted"> {t(`alertDetail.why.encodings.${encoding}`)}</span>
        )}
      </p>
      {said === null ? null : (
        <div className="min-w-0">
          <Said parts={said} />
          {read ? (
            <p className="mt-1 text-small text-muted">
              {t(field === null ? 'alertDetail.why.readLine' : 'alertDetail.why.read')}
            </p>
          ) : null}
        </div>
      )}
    </li>
  );
}

/** `a`, `b` and `c`, each as the rule writes it: the spaces at its ends count. */
function Values({ values }: { values: readonly string[] }) {
  const format = useFormat();
  return format.list(values).map((part, index) =>
    part.type === 'element' ? (
      <code
        key={index}
        className="rounded-badge bg-chip box-decoration-clone px-1 py-0.5 font-mono text-small whitespace-pre-wrap text-fg [overflow-wrap:anywhere]"
      >
        {part.value}
      </code>
    ) : (
      <Fragment key={index}>{part.value}</Fragment>
    ),
  );
}

/** A line break in the value would hide what follows it, or make the row as tall as one likes. */
function inOneLine(text: string): string {
  return text.replace(/\r\n|[\n\r\u2028\u2029]/g, '↵');
}

function Said({ parts }: { parts: readonly SaidPart[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <p className="min-w-0 rounded-control border border-line bg-code px-2.5 py-1 font-mono text-caption leading-5 whitespace-pre-wrap [overflow-wrap:anywhere] text-fg">
      {parts.map((part, index) => {
        if ('cut' in part) {
          const left = t('alertDetail.why.cut', {
            count: part.cut,
            value: format.number(part.cut),
          });
          return (
            <span key={index} title={left} className="font-sans text-muted">
              <span aria-hidden="true"> […] </span>
              <span className="sr-only"> ({left}) </span>
            </span>
          );
        }
        const text = inOneLine(part.text);
        return part.hit ? (
          <mark key={index} className="rounded-xs bg-mark font-bold text-fg">
            {text}
          </mark>
        ) : (
          <Fragment key={index}>{text}</Fragment>
        );
      })}
    </p>
  );
}

// ---- a correlation ---------------------------------------------------------------------

/** The number that it takes: "10 or more", "between 101 and 200". */
function useAmount({ counts, limits }: CorrelationWhy): { amount: string; count: number } {
  const { t } = useTranslation();
  const format = useFormat();
  // How many events there are is a whole number, so more than 20 is 21 or more.
  const whole = !['value_sum', 'value_avg', 'value_median', 'value_percentile'].includes(counts);
  const asked = limits.map(({ is, number }) => {
    if (whole && is === 'gt') return { is: 'gte' as const, number: number + 1 };
    if (whole && is === 'lt') return { is: 'lte' as const, number: number - 1 };
    return { is, number };
  });
  const [low, high] = [asked.find(({ is }) => is === 'gte'), asked.find(({ is }) => is === 'lte')];
  const phrases =
    asked.length === 2 && low && high
      ? [
          t('alertDetail.why.limits.between', {
            low: format.number(low.number),
            high: format.number(high.number),
          }),
        ]
      : asked.map(({ is, number }) =>
          t(`alertDetail.why.limits.${is}`, { value: format.number(number) }),
        );
  const amount = format
    .list(phrases)
    .map(({ value }) => value)
    .join('');
  // "1 or more events", but "at most 1 event".
  return { amount, count: asked.every(({ is }) => is === 'gte') ? 2 : (asked.at(-1)?.number ?? 2) };
}

function sentenceOf({ counts, limits, silence }: CorrelationWhy) {
  if (silence) return 'silence';
  const waits = counts === 'temporal' || counts === 'temporal_ordered';
  return waits && limits.length > 0 ? (`${counts}_some` as const) : counts;
}

function Counted({ why }: { why: CorrelationWhy }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { amount, count } = useAmount(why);
  const links = why.rules.map(({ id, title }) => (
    <li key={id}>
      <Link to={`/rules/${id}`} className={LINK}>
        {title}
      </Link>
    </li>
  ));
  return (
    <>
      <p className="mb-3">
        {t(`alertDetail.why.counts.${sentenceOf(why)}`, {
          count,
          amount,
          percentile: format.number(why.percentile ?? 50),
          field: why.valueField,
          span: format.span(why.withinMs),
        })}
      </p>
      <DescriptionList
        items={[
          {
            term: t('alertDetail.why.rules', { count: links.length }),
            value:
              why.counts === 'temporal_ordered' ? (
                <ol className="flex list-inside list-decimal flex-col gap-1">{links}</ol>
              ) : (
                <ul className="flex flex-col gap-1">{links}</ul>
              ),
          },
          ...(why.same.length === 0
            ? []
            : [
                {
                  term: t('alertDetail.why.same'),
                  value: (
                    <ul className="flex flex-col gap-1">
                      {why.same.map(({ field, value }) => (
                        <li key={field} className="font-mono text-small [overflow-wrap:anywhere]">
                          {field}
                          {value === null ? null : (
                            <>
                              <span className="text-muted"> = </span>
                              {inOneLine(value)}
                            </>
                          )}
                        </li>
                      ))}
                    </ul>
                  ),
                },
              ]),
        ]}
      />
    </>
  );
}
