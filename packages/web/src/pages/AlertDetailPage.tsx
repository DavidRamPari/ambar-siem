import {
  foundApart,
  MAX_ALERT_EVENTS,
  MAX_ALERT_NAMES,
  type Alert,
  type AlertDetailResponse,
  type CountrySource,
  type Entity,
  type KnownThreat,
  type NamedInAlerts,
  type NormalizedEvent,
} from '@centinela/shared';
import { clsx } from 'clsx';
import {
  ChevronLeft,
  ChevronRight,
  Clock,
  Globe,
  LayoutGrid,
  Server,
  ShieldAlert,
  User,
  type LucideIcon,
} from 'lucide-react';
import { useId, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams, useSearchParams } from 'react-router';
import { z } from 'zod';
import { ApiError } from '../api/client';
import { useAlert } from '../api/hooks';
import { SeverityBadge, StatusBadge } from '../components/ui/Badges';
import { CopyButton } from '../components/ui/CopyButton';
import { DescriptionList } from '../components/ui/DescriptionList';
import { None } from '../components/ui/None';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { LoadingRegion, Skeleton, SkeletonLines, SkeletonText } from '../components/ui/Skeleton';
import { EmptyState, ErrorState, RefreshFailed } from '../components/ui/States';
import { AlertSummary } from '../features/alerts/AlertSummary';
import { addressRole, userDomains } from '../features/alerts/entities';
import { MonitorNext, MonitorPanel } from '../features/alerts/MonitorPanel';
import { OnThisHost } from '../features/alerts/OnThisHost';
import { RulePanel } from '../features/alerts/RulePanel';
import { Timeline } from '../features/alerts/timeline/Timeline';
import { TechniqueList } from '../features/attack/TechniqueList';
import { NamesOf } from '../features/entities/NamesOf';
import { CountryCredit } from '../features/entities/parts';
import { AlertCase } from '../features/cases/AlertCase';
import { AlertException } from '../features/exceptions/AlertException';
import { EventDrawer } from '../features/events/EventDrawer';
import { KnownThreats } from '../features/threats/KnownThreats';
import { AcknowledgeButton, TriagePanel } from '../features/alerts/TriagePanel';
import { WhyPanel } from '../features/alerts/WhyPanel';
import { useTriage } from '../features/alerts/use-triage';
import { PlaybookPanel } from '../features/alerts/playbook/PlaybookPanel';
import { useCan } from '../features/auth/hooks';
import { isLanguage } from '../i18n';
import { useFormat } from '../lib/format';
import { usePhone } from '../lib/media';
import { useDocumentTitle } from '../lib/document-title';
import { useParamUpdater } from '../lib/search-params';
import { useTitles } from '../features/rules/titles';

const idSchema = z.uuid();

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

/** Same calendar day in the browser's time zone. */
function sameDay(a: string, b: string): boolean {
  return new Date(a).toDateString() === new Date(b).toDateString();
}

export default function AlertDetailPage() {
  const params = useParams();
  const id = idSchema.safeParse(params.id);
  if (!id.success) return <AlertNotFound />;
  return <AlertDetail id={id.data} />;
}

function AlertNotFound() {
  const { t } = useTranslation();
  useDocumentTitle(t('alertDetail.notFound'));
  return (
    <section>
      <Breadcrumb />
      <EmptyState title={t('alertDetail.notFound')} />
    </section>
  );
}

/** "Alerts > host" on a computer (DElegidaDetalle), "< Alerts" on a phone (DTelAlerta). */
function Breadcrumb({ host }: { host?: string | null }) {
  const { t } = useTranslation();
  const phone = usePhone();
  return (
    <nav aria-label={t('common.breadcrumb')} className="text-small text-muted">
      <ol className="flex flex-wrap items-center gap-1.5">
        <li className="flex items-center">
          {phone ? (
            <ChevronLeft aria-hidden="true" strokeWidth={2} className="-ml-1 size-4 text-link" />
          ) : null}
          <Link to="/alerts" className={LINK}>
            {t('nav.alerts')}
          </Link>
        </li>
        {host && !phone ? (
          <li className="flex min-w-0 items-center gap-1.5">
            <ChevronRight aria-hidden="true" strokeWidth={2} className="size-3.5 shrink-0" />
            <span aria-current="page" className="truncate font-mono">
              {host}
            </span>
          </li>
        ) : null}
      </ol>
    </nav>
  );
}

/**
 * Alert detail (direction D): what happened, to which host and user, in the page's framed
 * area; the events behind it; how to work on it; the rule. Internals (keys, ids) wait in a
 * collapsed "Technical details". The controls to acknowledge and close it stay beside all
 * of that while the page scrolls.
 */
function AlertDetail({ id }: { id: string }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const detail = useAlert(id);
  // The tab names the rule once the alert is here; "Alert" (or "not found") until then.
  useDocumentTitle(
    (detail.data && titles.ofAlert(detail.data.alert)) ??
      (detail.error instanceof ApiError && detail.error.status === 404
        ? t('alertDetail.notFound')
        : t('tabTitles.alert')),
  );

  if (detail.data === undefined) {
    if (detail.isError) {
      return (
        <section>
          <Breadcrumb />
          <div className="mt-6">
            <ErrorState error={detail.error} onRetry={() => detail.refetch()} />
          </div>
        </section>
      );
    }
    return <AlertDetailSkeleton />;
  }
  return (
    <AlertView
      // A new alert is a new triage: the draft note and resolution start over.
      key={detail.data.alert.id}
      data={detail.data}
      refreshFailed={detail.isRefetchError ? detail.error : null}
      onRetry={() => void detail.refetch()}
    />
  );
}

function AlertView({
  data,
  refreshFailed,
  onRetry,
}: {
  data: AlertDetailResponse;
  refreshFailed: unknown;
  onRetry: () => void;
}) {
  const { t, i18n } = useTranslation();
  const titles = useTitles();
  const language = isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
  const phone = usePhone();
  const { alert, rule, monitor, events, why, about, countries, threats, inCase } = data;
  const system = alert.ruleType === 'system';
  const format = useFormat();
  // A rule counts each of its matches and holds the events of the first ones. A correlation
  // counts the times that it was met, which says nothing of its events: what tells that it can
  // have left some out is that it is full.
  const unheld = alert.ruleType === 'sigma' ? Math.max(0, alert.count - events.length) : 0;
  const full = alert.ruleType === 'correlation' && events.length >= MAX_ALERT_EVENTS;
  const triage = useTriage(alert);
  const can = useCan('analyst');
  // Who says that it is an attack is offered what an attack needs, and not a way to stop
  // hearing of it (S54-02).
  const real = triage.resolution === 'true_positive';

  return (
    <section>
      <PageHeader
        eyebrow={<Breadcrumb host={alert.host} />}
        title={titles.ofAlert(alert)}
        description={<HeaderMeta alert={alert} />}
        // From 1280 px the triage panel, with the same button, is beside the title.
        actions={phone ? undefined : <AcknowledgeButton triage={triage} className="xl:hidden" />}
      />
      {refreshFailed ? <RefreshFailed error={refreshFailed} onRetry={onRetry} /> : null}
      <div className={clsx(COLUMNS, why ? SIX_ROWS : FIVE_ROWS)}>
        <WhatHappened
          alert={alert}
          description={rule?.description ?? (monitor ? monitor.description[language] : null)}
          events={events}
          about={about}
          countries={countries}
          threats={threats}
        />
        {why ? (
          <WhyPanel
            why={why}
            eventTime={
              why.type === 'sigma' && events.length > 1
                ? events.find((event) => event.id === why.eventId)?.ts
                : undefined
            }
          />
        ) : null}
        <Panel
          title={t(
            why?.type === 'correlation' && why.silence
              ? 'alertDetail.timeline.beforeSilence'
              : 'alertDetail.timeline.title',
          )}
          aside={
            system
              ? undefined
              : unheld > 0
                ? t('alertDetail.timeline.firstOf', {
                    shown: format.number(events.length),
                    total: format.number(alert.count),
                  })
                : t('alertDetail.timeline.count', { count: events.length })
          }
        >
          {system ? (
            <p className="text-muted">{t('alertDetail.monitor.noEvents')}</p>
          ) : (
            <>
              {unheld > 0 ? (
                <TheRest alert={alert}>
                  {t('alertDetail.timeline.notAll', {
                    shown: format.number(events.length),
                    total: format.number(alert.count),
                  })}
                </TheRest>
              ) : full ? (
                <TheRest alert={alert}>
                  {t('alertDetail.timeline.full', { value: format.number(MAX_ALERT_EVENTS) })}
                </TheRest>
              ) : null}
              <Timeline events={events} />
            </>
          )}
        </Panel>
        <div className={BESIDE}>
          <div className="flex flex-col gap-4 xl:sticky xl:top-6">
            <TriagePanel triage={triage} />
            <AlertCase alert={alert} inCase={inCase} real={real} keep={triage.keep} />
            {rule && can && !real ? <AlertException alert={alert} /> : null}
            {alert.host && !system ? (
              <OnThisHost
                alert={alert}
                host={alert.host}
                shown={3}
                heading="h2"
                className={PANEL}
              />
            ) : null}
          </div>
        </div>
        {system ? (
          <>
            <div className={PANEL}>
              <MonitorNext monitorId={alert.ruleId} host={alert.entities.hosts[0]} />
            </div>
            <MonitorPanel alert={alert} monitor={monitor} />
          </>
        ) : (
          <>
            <PlaybookPanel
              ruleId={alert.ruleId}
              origin={rule?.origin}
              headingLevel="h2"
              // "What happened" already says it, at the top of the page.
              omit={ALREADY_SAID}
              className={PANEL}
            />
            <RulePanel alert={alert} rule={rule} />
          </>
        )}
        <TechnicalDetails alert={alert} />
      </div>
      <OpenEvent />
    </section>
  );
}

/** The event that was opened from the evidence, over the alert (S54). */
function OpenEvent() {
  const [params] = useSearchParams();
  const update = useParamUpdater();
  const id = idSchema.safeParse(params.get('event'));
  if (!id.success) return null;
  return <EventDrawer id={id.data} onClose={() => update({ event: undefined })} />;
}

/** Level, status, origin and "N times in X" under the title. */
function HeaderMeta({ alert }: { alert: Alert }) {
  const { t } = useTranslation();
  const format = useFormat();
  const span = Date.parse(alert.lastSeen) - Date.parse(alert.firstSeen);
  const times = t('alertDetail.matchesValue', {
    count: alert.count,
    value: format.number(alert.count),
  });
  return (
    <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-2 text-body">
      <SeverityBadge level={alert.level} size="lg" />
      <StatusBadge status={alert.status} />
      <span className="text-muted">{t(`ruleTypes.${alert.ruleType}`)}</span>
      <span className="text-muted">
        {span > 0 ? t('alertDetail.timesIn', { times, span: format.span(span) }) : times}
      </span>
    </span>
  );
}

/** One fact of "What happened": an icon and a term, then the value. */
function Fact({
  icon: Icon,
  term,
  children,
}: {
  icon: LucideIcon;
  term: string;
  children: ReactNode;
}) {
  return (
    <div className="contents">
      <dt className="flex items-start gap-2 text-muted">
        <Icon
          aria-hidden="true"
          strokeWidth={1.8}
          className="mt-0.5 size-4 shrink-0 max-sm:hidden"
        />
        {term}
      </dt>
      <dd className="min-w-0 break-words text-fg">{children}</dd>
    </div>
  );
}

/**
 * The events of that host in the time of the alert, and of its address when it names one alone:
 * the ones that it does not hold are among them.
 */
function restOf({ host, firstSeen, lastSeen, entities }: Alert): string {
  const [ip] = entities.ips;
  const params = new URLSearchParams({
    ...(host !== null && { host }),
    ...(ip !== undefined && entities.ips.length === 1 && { ip }),
    from: firstSeen,
    // A second more: the alert says when its last event was in milliseconds, and the events are
    // kept with their microseconds.
    to: new Date(Date.parse(lastSeen) + 1000).toISOString(),
  });
  return `/events?${params.toString()}`;
}

/**
 * An alert holds a hundred events: those of its first matches, and whoever is watched chooses
 * the order, with the ones that got nothing first. So the page says that there are more, and
 * where (whole-version review).
 */
function TheRest({ alert, children }: { alert: Alert; children: ReactNode }) {
  const { t } = useTranslation();
  return (
    <p className="mb-3 max-w-prose text-small text-muted">
      {children}{' '}
      <Link to={restOf(alert)} className={LINK}>
        {t('alertDetail.timeline.searchRest')}
      </Link>
    </p>
  );
}

/** Its events name more of them than the alert does (S55). */
function NotAll({ of, in: { entities } }: { of: NamedInAlerts; in: Alert }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (!entities.more?.includes(of)) return null;
  return (
    <p className="mt-1 max-w-prose text-small text-muted">
      {t('alertDetail.entities.notAll', { value: format.number(MAX_ALERT_NAMES) })}
    </p>
  );
}

const FACTS =
  'mt-4 grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-2.5 sm:grid-cols-[10rem_minmax(0,1fr)]';

function WhatHappened({
  alert,
  description,
  events,
  about,
  countries,
  threats,
}: {
  alert: Alert;
  /** The rule's description, or the monitor's in the page's language. */
  description: string | null;
  events: NormalizedEvent[];
  about: readonly Entity[];
  countries: CountrySource | null;
  threats: readonly KnownThreat[];
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const titleId = useId();
  const domains = userDomains(events);
  const roleOf = (address: string) => {
    const role = addressRole(address, events);
    if (role?.kind !== 'destination') return role && t('alertDetail.entities.roles.command');
    return role.port === null
      ? t('alertDetail.entities.roles.destinationAnywhere')
      : t('alertDetail.entities.roles.destination', { port: role.port });
  };
  const hosts = [...new Set([alert.host, ...alert.entities.hosts].filter((h) => h !== null))];
  const found = foundApart(alert);
  const span = Date.parse(alert.lastSeen) - Date.parse(alert.firstSeen);
  return (
    <section aria-labelledby={titleId} className={FRAME}>
      <h2 id={titleId} className="text-lead font-bold text-fg">
        {t('alertDetail.whatHappened')}
      </h2>
      <AlertSummary
        alert={alert}
        events={events}
        description={description}
        matters
        className="mt-1 max-w-prose text-lead"
      />
      <dl className={FACTS}>
        <Fact icon={Server} term={t('alertDetail.hosts')}>
          <NamesOf kind="host" names={hosts} about={about} />
          <NotAll of="hosts" in={alert} />
        </Fact>
        <Fact icon={Globe} term={t('alertDetail.entities.ips')}>
          <NamesOf kind="address" names={alert.entities.ips} about={about} says={roleOf} />
          <NotAll of="ips" in={alert} />
          <CountryCredit source={countries} className="mt-1" />
        </Fact>
        <Fact icon={User} term={t('alertDetail.entities.users')}>
          <NamesOf
            kind="user"
            names={alert.entities.users}
            about={about}
            display={(user) => domains.get(user) ?? user}
          />
          <NotAll of="users" in={alert} />
        </Fact>
        <Fact icon={Clock} term={t('alertDetail.when')}>
          {span > 0 ? (
            <span className="font-mono">
              {t('alertDetail.whenRange', {
                from: format.dateTime(alert.firstSeen),
                to: sameDay(alert.firstSeen, alert.lastSeen)
                  ? format.timeWithSeconds(alert.lastSeen)
                  : format.dateTime(alert.lastSeen),
              })}{' '}
              <span className="font-sans text-muted">({format.span(span)})</span>
            </span>
          ) : (
            <time dateTime={alert.firstSeen} className="font-mono">
              {format.dateTime(alert.firstSeen)}
            </time>
          )}
          {found ? (
            <p className="mt-1 max-w-prose text-muted">
              {t('alertDetail.foundApart', { time: format.dateTime(found) })}
            </p>
          ) : null}
        </Fact>
        {threats.length > 0 ? (
          <Fact icon={ShieldAlert} term={t('threats.known.title')}>
            <KnownThreats threats={threats} />
          </Fact>
        ) : null}
        <Fact icon={LayoutGrid} term={t('alertDetail.attack')}>
          <TechniqueList techniques={alert.techniques} tactics={alert.tactics} />
        </Fact>
      </dl>
    </section>
  );
}

function TechnicalDetails({ alert }: { alert: Alert }) {
  const { t } = useTranslation();
  const format = useFormat();
  const mono = (value: string | null) =>
    value ? (
      <span className="flex items-center gap-0.5">
        <span className="font-mono text-small break-all">{value}</span>
        <CopyButton value={value} />
      </span>
    ) : (
      <None />
    );
  return (
    <details className={`group ${PANEL} py-2`}>
      <summary className="-mx-1.5 flex h-10 w-fit cursor-pointer list-none items-center gap-2 rounded-control px-1.5 font-bold text-fg transition-colors duration-100 hover:bg-hover active:bg-pressed [&::-webkit-details-marker]:hidden">
        <ChevronRight
          aria-hidden="true"
          strokeWidth={2}
          className="size-4 transition-transform duration-100 group-open:rotate-90"
        />
        {t('alertDetail.technical')}
      </summary>
      <div className="mt-2 mb-2 pl-6">
        <DescriptionList
          items={[
            { term: t('alertDetail.alertId'), value: mono(alert.id) },
            { term: t('alertDetail.ruleId'), value: mono(alert.ruleId) },
            { term: t('alertDetail.groupKey'), value: mono(alert.groupKey) },
            { term: t('alertDetail.dedupKey'), value: mono(alert.dedupKey) },
            {
              term: t('alertDetail.firstSeen'),
              value: <time dateTime={alert.firstSeen}>{format.dateTime(alert.firstSeen)}</time>,
            },
            {
              term: t('alertDetail.lastSeen'),
              value: <time dateTime={alert.lastSeen}>{format.dateTime(alert.lastSeen)}</time>,
            },
            {
              term: t('alertDetail.resolution'),
              value: alert.resolution ? t(`resolutions.${alert.resolution}`) : <None feminine />,
            },
            { term: t('alertDetail.note'), value: alert.note ?? <None feminine /> },
            {
              term: t('alertDetail.createdAt'),
              value: <time dateTime={alert.createdAt}>{format.dateTime(alert.createdAt)}</time>,
            },
            {
              term: t('alertDetail.updatedAt'),
              value: <time dateTime={alert.updatedAt}>{format.dateTime(alert.updatedAt)}</time>,
            },
          ]}
        />
      </div>
    </details>
  );
}

/**
 * One column to read, from what happened to the rule, and from 1280 px the controls beside
 * it (S50b-05). The response guide used to share the narrow column with them: real guides
 * have a dozen steps, which made it 1,500 px tall next to an empty half of the page. The
 * page's order is the reading order, so on a phone the controls follow the evidence.
 *
 * The panels of the reading column take the rows: five, or six when it is known why the rule
 * was triggered. The last row takes what is left when the controls are the taller side, so no
 * panel is stretched.
 */
const COLUMNS =
  'grid grid-cols-1 gap-4 *:min-w-0 xl:grid-cols-[minmax(0,1fr)_360px] xl:*:col-start-1 xl:*:last:self-start';
const FIVE_ROWS = 'xl:grid-rows-[repeat(4,auto)_1fr]';
const SIX_ROWS = 'xl:grid-rows-[repeat(5,auto)_1fr]';
const BESIDE = 'xl:col-start-2! xl:row-start-1 xl:row-end-[-1]';
const ALREADY_SAID = ['summary', 'whyItMatters'] as const;
const PANEL = 'rounded-panel border border-line bg-raised px-4 py-4';
const FRAME = 'answer-frame px-4 py-4 sm:px-5 sm:py-5';

/**
 * The alert page before its first answer: the same header, columns and panel headings,
 * with placeholders for the title, the facts, the events and the triage controls.
 */
function AlertDetailSkeleton() {
  const { t } = useTranslation();
  const terms = [
    t('alertDetail.hosts'),
    t('alertDetail.entities.ips'),
    t('alertDetail.entities.users'),
    t('alertDetail.when'),
    t('alertDetail.attack'),
  ];
  return (
    <LoadingRegion label={t('alertDetail.loading')}>
      <PageHeader
        eyebrow={<Breadcrumb />}
        title={
          <span className="block">
            <SkeletonText className="w-[min(32rem,80%)]" />
          </span>
        }
        description={
          <span className="mt-1 flex items-center gap-x-5 text-body">
            <Skeleton className="h-6 w-24 rounded-badge" />
            <Skeleton className="h-6 w-28 rounded-badge" />
          </span>
        }
      />
      <div className={clsx(COLUMNS, FIVE_ROWS)}>
        <div className={FRAME}>
          <p className="text-lead font-bold text-fg">{t('alertDetail.whatHappened')}</p>
          <SkeletonLines lines={2} className="mt-1 max-w-prose text-lead" />
          <DescriptionList
            className="mt-4"
            items={terms.map((term, index) => ({
              term,
              value: <SkeletonText className={index % 2 === 0 ? 'w-1/2' : 'w-1/3'} />,
            }))}
          />
        </div>
        <div className={PANEL}>
          <p className="mb-3 text-lead font-bold text-fg">{t('alertDetail.timeline.title')}</p>
          <ul aria-hidden="true" className="flex flex-col">
            {[0, 1, 2, 3].map((index) => (
              <li
                key={index}
                className="grid grid-cols-1 gap-x-3 gap-y-1 border-t border-line py-3 first:border-t-0 first:pt-0 sm:grid-cols-[8.5rem_minmax(0,1fr)]"
              >
                <SkeletonText className="w-16" />
                <span className="flex flex-col gap-1.5">
                  <SkeletonText className={index % 2 === 0 ? 'w-3/4' : 'w-2/3'} />
                  <Skeleton className="h-10 w-full rounded-control" />
                </span>
              </li>
            ))}
          </ul>
        </div>
        <div className={BESIDE}>
          <div className={PANEL}>
            <p className="mb-3 text-lead font-bold text-fg">{t('alertDetail.next')}</p>
            <div className="flex flex-col gap-4">
              <SkeletonLines lines={2} />
              <Skeleton className="h-[4.75rem] w-full rounded-control" />
              <Skeleton className="h-10 w-full rounded-control" />
            </div>
          </div>
        </div>
      </div>
    </LoadingRegion>
  );
}
