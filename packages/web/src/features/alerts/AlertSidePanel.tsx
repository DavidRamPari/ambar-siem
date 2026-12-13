/**
 * The side panel of Alerts (DESIGN.md §5, S50-01): the chosen alert's summary next to the
 * list, so the analyst does not go back and forth for every alert. It follows Elastic's
 * flyout (DESIGN.md principle 8): focus enters when it opens, returns to the row when it
 * closes, and Escape closes it. The arrow keys, or the two buttons, move to the alert above
 * or below in the list. It shows what the list and the alert's page already know; acting
 * on it is the same "Acknowledge" as the triage panel.
 */
import type { Alert } from '@centinela/shared';
import {
  CheckCheck,
  ChevronDown,
  ChevronUp,
  Clock,
  Monitor,
  User,
  Activity,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, type KeyboardEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useAlert, useAlertsPage, useUpdateAlert } from '../../api/hooks';
import { SeverityBadge, StatusBadge, TechniqueChip } from '../../components/ui/Badges';
import { Button } from '../../components/ui/Button';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { useToasts } from '../../components/ui/toast-context';
import { useAttackIndex } from '../../lib/attack';
import { describeError } from '../../lib/error-text';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { rangeQuery } from '../../lib/time-range';
import { isLanguage } from '../../i18n';

/** Alerts counted for "On this host"; more shows as "100+". */
const HOST_ALERTS_LIMIT = 100;

interface AlertSidePanelProps {
  alert: Alert;
  /** 1-based place of the alert in the list, and the list's length. */
  position: number;
  total: number;
  onPrevious: (() => void) | undefined;
  onNext: (() => void) | undefined;
  onClose: () => void;
}

export function AlertSidePanel({
  alert,
  position,
  total,
  onPrevious,
  onNext,
  onClose,
}: AlertSidePanelProps) {
  const { t, i18n } = useTranslation();
  const language = isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
  const format = useFormat();
  const heading = useRef<HTMLHeadingElement>(null);
  const detail = useAlert(alert.id);
  const index = useAttackIndex();

  // Focus enters the panel when it opens and when it moves to another alert.
  useEffect(() => {
    heading.current?.focus();
  }, [alert.id]);

  function onKeyDown(event: KeyboardEvent<HTMLElement>) {
    if (event.key === 'Escape') {
      event.preventDefault();
      onClose();
      return;
    }
    const target = event.target;
    const typing =
      target instanceof HTMLElement && target.closest('input, textarea, select') !== null;
    if (typing) return;
    if (event.key === 'ArrowUp' && onPrevious) {
      event.preventDefault();
      onPrevious();
    } else if (event.key === 'ArrowDown' && onNext) {
      event.preventDefault();
      onNext();
    }
  }

  const description =
    detail.data?.rule?.description ??
    (detail.data?.monitor ? detail.data.monitor.description[language] : null);
  const firstEvent = detail.data?.events[0];
  const user = alert.entities.users[0];
  const technique = alert.techniques[0];
  const techniqueName = technique ? index.data?.technique(technique)?.name : undefined;
  const tactics = alert.tactics.map((tactic) => index.data?.tactic(tactic)?.name ?? tactic);

  return (
    <aside
      aria-labelledby="alert-panel-title"
      onKeyDown={onKeyDown}
      className="flex h-full flex-col border-l border-line bg-raised"
    >
      <div className="flex items-center justify-between gap-2 px-5 pt-4">
        <p className="text-small text-muted">
          {t('alerts.panel.position', {
            position: format.number(position),
            total: format.number(total),
          })}
        </p>
        <div className="flex items-center">
          <IconButton label={t('alerts.panel.previous')} onClick={onPrevious}>
            <ChevronUp aria-hidden="true" className="size-4" />
          </IconButton>
          <IconButton label={t('alerts.panel.next')} onClick={onNext}>
            <ChevronDown aria-hidden="true" className="size-4" />
          </IconButton>
          <IconButton label={t('alerts.panel.close')} onClick={onClose}>
            <X aria-hidden="true" className="size-4" />
          </IconButton>
        </div>
      </div>

      <div className="relative flex-1 overflow-y-auto px-5 pb-5">
        <h2
          id="alert-panel-title"
          ref={heading}
          tabIndex={-1}
          className="mt-1 text-[1.286rem] leading-7 font-bold text-fg focus-visible:outline-offset-4"
        >
          {alert.ruleTitle}
        </h2>
        <p className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <SeverityBadge level={alert.level} />
          <StatusBadge status={alert.status} />
          <span className="text-small text-muted">{t(`ruleTypes.${alert.ruleType}`)}</span>
        </p>

        <div className="mt-4 border-t border-line pt-4">
          <h3 className="text-small font-bold text-muted">{t('alerts.panel.whatHappened')}</h3>
          {detail.data === undefined && detail.isPending ? (
            <SkeletonLines lines={2} className="mt-1.5" />
          ) : (
            <p className="mt-1 text-fg">{description ?? t('alerts.panel.noDescription')}</p>
          )}
          <dl className="mt-3 grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5">
            <Fact icon={Monitor} term={t('alerts.panel.host')}>
              {alert.host ? (
                <Link
                  to={`/hosts`}
                  className="font-mono text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
                >
                  {alert.host}
                </Link>
              ) : (
                <span className="text-muted">{t('common.none')}</span>
              )}
            </Fact>
            <Fact icon={User} term={t('alerts.panel.user')}>
              {user ? (
                <span className="font-mono">{user}</span>
              ) : (
                <span className="text-muted">{t('common.none')}</span>
              )}
            </Fact>
            <Fact icon={Clock} term={t('alerts.panel.when')}>
              <time dateTime={alert.lastSeen} className="font-mono">
                {format.dateTime(alert.lastSeen)}
              </time>
            </Fact>
            <Fact icon={Activity} term={t('alerts.panel.count')}>
              {format.number(alert.count)}
            </Fact>
            <Fact icon={null} term={t('alerts.panel.attack')}>
              {technique ? (
                <span className="flex flex-col gap-0.5">
                  <span className="flex flex-wrap items-center gap-1.5">
                    <TechniqueChip id={technique} />
                    {techniqueName ? <span>{techniqueName}</span> : null}
                    {alert.techniques.length > 1 ? (
                      <span className="text-muted">
                        {t('alerts.panel.moreTechniques', { count: alert.techniques.length - 1 })}
                      </span>
                    ) : null}
                  </span>
                  {tactics.length > 0 ? (
                    <span className="text-muted">{tactics.join(', ')}</span>
                  ) : null}
                </span>
              ) : (
                <span className="text-muted">{t('common.none')}</span>
              )}
            </Fact>
          </dl>
        </div>

        {alert.host ? <OnThisHost alert={alert} host={alert.host} /> : null}

        {firstEvent ? (
          <div className="mt-4">
            <h3 className="text-small font-bold text-muted">{t('alerts.panel.event')}</h3>
            {/* Log content is attacker-controlled: plain text in a <pre>, never HTML. */}
            <pre
              tabIndex={0}
              aria-label={t('alerts.panel.event')}
              className="relative mt-1.5 max-h-40 overflow-auto rounded-control border border-line bg-code px-3 py-2 font-mono text-caption whitespace-pre-wrap break-all text-fg"
            >
              {firstEvent.message}
            </pre>
          </div>
        ) : null}
      </div>

      <PanelActions alert={alert} />
    </aside>
  );
}

function IconButton({
  label,
  onClick,
  children,
}: {
  label: string;
  onClick: (() => void) | undefined;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      disabled={onClick === undefined}
      onClick={onClick}
      className="grid size-8 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:bg-pressed disabled:cursor-not-allowed disabled:opacity-40"
    >
      {children}
    </button>
  );
}

function Fact({
  icon: Icon,
  term,
  children,
}: {
  icon: typeof Monitor | null;
  term: string;
  children: ReactNode;
}) {
  return (
    <>
      <dt className="flex items-start gap-2 text-muted">
        {Icon ? (
          <Icon aria-hidden="true" strokeWidth={1.8} className="mt-0.5 size-4 shrink-0" />
        ) : (
          <span aria-hidden="true" className="size-4 shrink-0" />
        )}
        {term}
      </dt>
      <dd className="min-w-0 break-words text-fg">{children}</dd>
    </>
  );
}

/** How many other alerts the same host raised in the last 24 hours, linked to the list. */
function OnThisHost({ alert, host }: { alert: Alert; host: string }) {
  const { t } = useTranslation();
  const format = useFormat();
  const query = useMemo(
    () => ({
      ...rangeQuery({ kind: 'preset', preset: '24h' }),
      host,
      limit: HOST_ALERTS_LIMIT,
    }),
    [host],
  );
  const page = useAlertsPage(query);
  const others = page.data?.items.filter((item) => item.id !== alert.id).length;
  const more = page.data?.nextCursor !== null && page.data?.nextCursor !== undefined;
  const href = `/alerts?${new URLSearchParams({ host, range: '24h' }).toString()}`;
  return (
    <div className="mt-4">
      <h3 className="text-small font-bold text-muted">{t('alerts.panel.onThisHost')}</h3>
      {others === undefined ? (
        <SkeletonLines lines={1} className="mt-1.5" />
      ) : others === 0 ? (
        <p className="mt-1 text-fg">{t('alerts.panel.noOthers', { host })}</p>
      ) : (
        <p className="mt-1 text-fg">
          <strong className="font-bold">
            {t('alerts.panel.others', {
              count: others,
              value: `${format.number(others)}${more ? '+' : ''}`,
            })}
          </strong>{' '}
          {t('alerts.panel.othersOn', { host })}{' '}
          <Link
            to={href}
            className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
          >
            {t('alerts.panel.seeThem')}
          </Link>
        </p>
      )}
    </div>
  );
}

function PanelActions({ alert }: { alert: Alert }) {
  const { t } = useTranslation();
  const update = useUpdateAlert(alert.id);
  const flight = useSingleFlight();
  const { push } = useToasts();
  return (
    <div className="flex flex-col gap-2 border-t border-line px-5 py-4">
      <div className="flex flex-wrap gap-2">
        {alert.status === 'new' ? (
          <Button
            variant="primary"
            icon={CheckCheck}
            loading={flight.busy}
            onClick={() =>
              flight.run(() =>
                update.mutateAsync(
                  { status: 'acknowledged' },
                  {
                    onSuccess: () => push({ title: t('triage.updated') }),
                    onError: (error) =>
                      push({
                        tone: 'error',
                        title: t('alerts.panel.failed'),
                        description: describeError(t, error).action,
                      }),
                  },
                ),
              )
            }
          >
            {t('alerts.panel.acknowledge')}
          </Button>
        ) : null}
        <Link
          to={`/alerts/${alert.id}`}
          className="inline-flex h-10 items-center rounded-control border border-line-strong px-3.5 font-bold text-fg transition-colors duration-100 hover:border-line-hover hover:bg-hover active:bg-pressed"
        >
          {t('alerts.panel.open')}
        </Link>
      </div>
      <p className="text-caption text-muted">{t('alerts.panel.keys')}</p>
    </div>
  );
}
