/**
 * One host, user or address (S28): what its points of risk are made of, what happened to it in
 * order, whoever else is in its alerts, and what an analyst says of it.
 */
import {
  ENTITY_KINDS,
  IMPORTANCES,
  MAX_ENTITY_ALERTS,
  MAX_ENTITY_NOTE_LENGTH,
  MAX_ENTITY_OWNER_LENGTH,
  RISK_IMPORTANCE,
  RISK_POINTS,
  isSharedAccount,
  type Alert,
  type Entity,
  type EntityDetail,
  type EntityKind,
  type Importance,
} from '@centinela/shared';
import { ChevronLeft, ChevronRight, Search } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router';
import { LevelPips } from '../../components/ui/Badges';
import { Button, ButtonLink } from '../../components/ui/Button';
import { CopyButton } from '../../components/ui/CopyButton';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { SelectField, TextArea, TextField } from '../../components/ui/Fields';
import { None } from '../../components/ui/None';
import { PageHeader } from '../../components/ui/PageHeader';
import { Panel } from '../../components/ui/Panel';
import { LoadingRegion, Skeleton, SkeletonLines, SkeletonText } from '../../components/ui/Skeleton';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { usePhone } from '../../lib/media';
import { useSingleFlight } from '../../lib/single-flight';
import { useCan } from '../auth/hooks';
import { KnownThreats } from '../threats/KnownThreats';
import { useEntity, useSayOfEntity } from './hooks';
import { entityPath, eventsPath, nameOfPath } from './links';
import { AddressPlace, CountryCredit, EntityTags, RiskPoints } from './parts';
import { othersIn } from './others';
import { useTitles } from '../rules/titles';

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';
/** What it is made of and what happened, and from 1280 px what is said of it beside them. */
const COLUMNS = 'grid grid-cols-1 gap-4 *:min-w-0 xl:grid-cols-[minmax(0,1fr)_360px]';

export default function EntityPage() {
  const { t } = useTranslation();
  const params = useParams();
  const kind = ENTITY_KINDS.find((item) => item === params['kind']);
  const written = params['name'];
  const name = written === undefined ? undefined : nameOfPath(written);
  if (kind === undefined || name === undefined) {
    return (
      <section>
        <Breadcrumb />
        <EmptyState title={t('entities.page.notFound')} />
      </section>
    );
  }
  // Another one is another form.
  return <EntityView key={`${kind} ${name}`} kind={kind} name={name} />;
}

function Breadcrumb({ kind }: { kind?: EntityKind }) {
  const { t } = useTranslation();
  const phone = usePhone();
  const to = kind === undefined || kind === 'host' ? '/risk' : `/risk?kind=${kind}`;
  return (
    <nav aria-label={t('common.breadcrumb')} className="text-small text-muted">
      <ol className="flex flex-wrap items-center gap-1.5">
        <li className="flex items-center">
          {phone ? (
            <ChevronLeft aria-hidden="true" strokeWidth={2} className="-ml-1 size-4 text-link" />
          ) : null}
          <Link to={to} className={LINK}>
            {t('nav.risk')}
          </Link>
        </li>
        {kind && !phone ? (
          <li className="flex items-center gap-1.5">
            <ChevronRight aria-hidden="true" strokeWidth={2} className="size-3.5 shrink-0" />
            <span aria-current="page">{t(`entities.kind.${kind}`)}</span>
          </li>
        ) : null}
      </ol>
    </nav>
  );
}

function EntityView({ kind, name }: { kind: EntityKind; name: string }) {
  const { t } = useTranslation();
  const detail = useEntity(kind, name);
  const shown = detail.data?.entity.name ?? name;
  useDocumentTitle(shown);
  const shared = kind === 'user' && isSharedAccount(name);
  return (
    <section>
      <PageHeader
        eyebrow={<Breadcrumb kind={kind} />}
        title={<span className="font-mono [overflow-wrap:anywhere]">{shown}</span>}
        titleAside={<CopyButton value={shown} />}
        description={
          detail.data && !shared ? <HeaderMeta entity={detail.data.entity} /> : undefined
        }
        actions={
          <ButtonLink to={eventsPath(kind, shown)} icon={Search}>
            {t('entities.page.events')}
          </ButtonLink>
        }
      />
      {detail.data === undefined ? (
        detail.isError ? (
          <ErrorState error={detail.error} onRetry={() => detail.refetch()} />
        ) : (
          <PageSkeleton />
        )
      ) : (
        <>
          {detail.isRefetchError ? (
            <RefreshFailed error={detail.error} onRetry={() => detail.refetch()} />
          ) : null}
          {shared ? (
            <EmptyState
              title={t('entities.page.shared')}
              description={t('entities.page.sharedHint')}
            />
          ) : (
            <div className={COLUMNS}>
              <div className="flex flex-col gap-4">
                {detail.data.threats.length > 0 ? (
                  <Panel title={t('threats.known.title')}>
                    <KnownThreats threats={detail.data.threats} />
                  </Panel>
                ) : null}
                <Reasons detail={detail.data} />
                <WhatHappened detail={detail.data} />
              </div>
              <div className="flex flex-col gap-4">
                <About entity={detail.data.entity} />
                <Others detail={detail.data} />
                <CountryCredit source={detail.data.countries} />
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function HeaderMeta({ entity }: { entity: Entity }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-2 text-body">
      <RiskPoints points={entity.points} risk={entity.risk} size="lg" />
      <EntityTags entity={entity} />
      <span className="text-muted">
        {t('entities.openAlerts', {
          count: entity.openAlerts,
          value: format.number(entity.openAlerts),
        })}
      </span>
      {entity.address ? (
        <span className="text-muted">
          <AddressPlace address={entity.address} />
        </span>
      ) : null}
    </span>
  );
}

const HEAD = 'px-3 py-2 text-left text-small font-semibold text-muted';
const CELL = 'px-3 py-2.5 align-baseline';

/** The sum, as somebody would write it to check it. */
function Reasons({ detail: { entity, reasons } }: { detail: EntityDetail }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  const sum = reasons.reduce((total, { points }) => total + points, 0);
  const times = RISK_IMPORTANCE[entity.importance];
  return (
    <Panel title={t('entities.page.reasons')}>
      {reasons.length === 0 ? (
        <EmptyState
          compact
          title={t('entities.page.noReasons')}
          description={t('entities.page.noReasonsHint')}
        />
      ) : (
        <>
          <div className="relative -mx-4 overflow-x-auto">
            <table className="w-full border-collapse">
              <caption className="sr-only">{t('entities.page.reasons')}</caption>
              <thead>
                <tr className="border-b border-line">
                  <th scope="col" className={`${HEAD} pl-4`}>
                    {t('entities.page.rule')}
                  </th>
                  <th scope="col" className={`${HEAD} hidden sm:table-cell`}>
                    {t('entities.page.last')}
                  </th>
                  <th scope="col" className={`${HEAD} hidden text-right sm:table-cell`}>
                    {t('nav.alerts')}
                  </th>
                  <th scope="col" className={`${HEAD} pr-4 text-right`}>
                    {t('entities.page.points')}
                  </th>
                </tr>
              </thead>
              <tbody>
                {reasons.map((reason) => (
                  <tr key={reason.ruleId} className="border-b border-line">
                    <td className={`${CELL} pl-4`}>
                      <span className="grid grid-cols-[auto_minmax(0,1fr)] items-start gap-x-2.5">
                        <span className="flex h-[1lh] items-center">
                          <LevelPips level={reason.level} />
                        </span>
                        <span>
                          <span className="sr-only">{t(`levels.${reason.level}`)}: </span>
                          <Link to={`/rules/${reason.ruleId}`} className={LINK}>
                            {titles.ofAlert(reason)}
                          </Link>
                        </span>
                      </span>
                    </td>
                    <td className={`${CELL} hidden whitespace-nowrap text-muted sm:table-cell`}>
                      <time dateTime={reason.lastSeen} title={format.dateTime(reason.lastSeen)}>
                        {format.relative(reason.lastSeen)}
                      </time>
                    </td>
                    <td className={`${CELL} hidden text-right font-mono sm:table-cell`}>
                      {format.number(reason.alerts)}
                    </td>
                    <td className={`${CELL} pr-4 text-right font-mono font-bold`}>
                      {format.number(reason.points)}
                    </td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <th
                    scope="row"
                    colSpan={3}
                    className={`${CELL} pl-4 text-left font-bold max-sm:hidden`}
                  >
                    <Total sum={sum} times={times} importance={entity.importance} />
                  </th>
                  <th scope="row" className={`${CELL} pl-4 text-left font-bold sm:hidden`}>
                    <Total sum={sum} times={times} importance={entity.importance} />
                  </th>
                  <td className={`${CELL} pr-4 text-right font-mono text-lead font-extrabold`}>
                    {format.number(entity.points)}
                  </td>
                </tr>
              </tfoot>
            </table>
          </div>
          <p className="mt-3 max-w-prose text-small text-muted">
            {t('entities.page.howItCounts', {
              critical: RISK_POINTS.critical,
              high: RISK_POINTS.high,
              medium: RISK_POINTS.medium,
              low: RISK_POINTS.low,
            })}
          </p>
        </>
      )}
    </Panel>
  );
}

function Total({ sum, times, importance }: { sum: number; times: number; importance: Importance }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (importance === 'normal') return <>{t('entities.page.total')}</>;
  return (
    <>
      {t('entities.page.totalTimes', {
        sum: format.number(sum),
        times: format.number(times),
        importance: t(`entities.importanceTag.${importance}`).toLocaleLowerCase(format.locale),
      })}
    </>
  );
}

/** From the first one to the last, as it went on. */
function WhatHappened({ detail: { entity, alerts } }: { detail: EntityDetail }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  if (alerts.length === 0) return null;
  const inOrder = [...alerts].sort((a, b) => a.firstSeen.localeCompare(b.firstSeen));
  return (
    <Panel
      title={t('entities.page.happened')}
      aside={
        alerts.length === MAX_ENTITY_ALERTS
          ? t('entities.page.newest', { value: format.number(MAX_ENTITY_ALERTS) })
          : undefined
      }
    >
      <ol className="flex flex-col">
        {inOrder.map((alert) => (
          <li key={alert.id} className="border-t border-line first:border-t-0">
            <Link
              to={`/alerts/${alert.id}`}
              className="-mx-2 grid grid-cols-[auto_minmax(0,1fr)] items-start gap-x-3 rounded-control px-2 py-2.5 transition-colors duration-100 hover:bg-hover active:bg-pressed sm:grid-cols-[8.5rem_auto_minmax(0,1fr)]"
            >
              <time
                dateTime={alert.firstSeen}
                className="text-small text-muted max-sm:col-span-2 sm:pt-px"
              >
                {format.shortDateTime(alert.firstSeen)}
              </time>
              <span className="flex h-[1lh] items-center">
                <LevelPips level={alert.level} />
              </span>
              <span className="flex min-w-0 flex-col">
                <span className="font-semibold text-fg">
                  <span className="sr-only">{t(`levels.${alert.level}`)}: </span>
                  {titles.ofAlert(alert)}
                </span>
                <WhoElse alert={alert} own={entity.name} />
              </span>
            </Link>
          </li>
        ))}
      </ol>
    </Panel>
  );
}

/** The host, a user and an address of the alert in a line, but for the one of the page. */
function WhoElse({ alert: { host, entities }, own }: { alert: Alert; own: string }) {
  const names = [host, entities.users[0], entities.ips[0]].filter(
    (name) => name && name.toLowerCase() !== own.toLowerCase(),
  );
  if (names.length === 0) return null;
  return (
    <span className="font-mono text-small text-muted [overflow-wrap:anywhere]">
      {names.join(', ')}
    </span>
  );
}

/** Whoever is in the same alerts, those that are in more of them first. */
function Others({ detail: { entity, alerts } }: { detail: EntityDetail }) {
  const { t } = useTranslation();
  const others = othersIn(alerts, entity);
  if (others.length === 0) return null;
  return (
    <Panel title={t('entities.page.others')}>
      <ul className="flex flex-col gap-1.5">
        {others.map(({ kind, name, alerts: count }) => (
          <li key={`${kind} ${name}`} className="flex items-baseline justify-between gap-3">
            <span className="min-w-0">
              <Link
                to={entityPath(kind, name)}
                className={`font-mono [overflow-wrap:anywhere] ${LINK}`}
              >
                {name}
              </Link>{' '}
              <span className="text-small text-muted">{t(`entities.kindIn.${kind}`)}</span>
            </span>
            <span className="shrink-0 text-small text-muted">
              {t('entities.page.inAlerts', { count, value: count })}
            </span>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

/** What is known of it, and what the organization says, which an analyst changes. */
function About({ entity }: { entity: Entity }) {
  const { t } = useTranslation();
  const format = useFormat();
  const can = useCan('analyst');
  const when = (iso: string) => (
    <time dateTime={iso} title={format.dateTime(iso)}>
      {format.relative(iso)}
    </time>
  );
  return (
    <Panel title={t('entities.page.about')}>
      {entity.kind === 'address' ? null : entity.knownSince === null ||
        entity.lastSeenAt === null ? (
        <p className="mb-4 text-fg">{t(`entities.page.neverSeen.${entity.kind}`)}</p>
      ) : (
        <DescriptionList
          className="mb-4"
          items={[
            { term: t('entities.page.knownSince'), value: when(entity.knownSince) },
            { term: t('entities.page.lastSeen'), value: when(entity.lastSeenAt) },
          ]}
        />
      )}
      {can ? <SayForm entity={entity} /> : <Said entity={entity} />}
    </Panel>
  );
}

function Said({ entity }: { entity: Entity }) {
  const { t } = useTranslation();
  return (
    <DescriptionList
      items={[
        {
          term: t('entities.importance.label'),
          value: t(`entities.importance.${entity.importance}`),
        },
        { term: t('entities.page.owner'), value: entity.owner ?? <None /> },
        { term: t('entities.page.note'), value: entity.note ?? <None feminine /> },
      ]}
    />
  );
}

function SayForm({ entity }: { entity: Entity }) {
  const { t } = useTranslation();
  const say = useSayOfEntity(entity.kind, entity.name);
  const flight = useSingleFlight();
  const [importance, setImportance] = useState(entity.importance);
  const [owner, setOwner] = useState(entity.owner ?? '');
  const [note, setNote] = useState(entity.note ?? '');
  const changed =
    importance !== entity.importance ||
    owner.trim() !== (entity.owner ?? '') ||
    note.trim() !== (entity.note ?? '');

  function submit(event: FormEvent) {
    event.preventDefault();
    if (changed) flight.run(() => say.mutateAsync({ importance, owner, note }));
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
      <SelectField
        label={t('entities.importance.label')}
        value={importance}
        onChange={(event) => {
          const chosen = IMPORTANCES.find((item) => item === event.target.value);
          if (chosen) setImportance(chosen);
        }}
        options={IMPORTANCES.map((value) => ({
          value,
          label: t(`entities.importance.${value}`),
        }))}
      />
      <TextField
        label={t('entities.page.owner')}
        value={owner}
        maxLength={MAX_ENTITY_OWNER_LENGTH}
        onChange={(event) => setOwner(event.target.value)}
      />
      <TextArea
        label={t('entities.page.note')}
        value={note}
        rows={3}
        maxLength={MAX_ENTITY_NOTE_LENGTH}
        onChange={(event) => setNote(event.target.value)}
      />
      {say.isError ? <ErrorState error={say.error} /> : null}
      <div className="flex items-center gap-3">
        <Button type="submit" variant="primary" loading={flight.busy} disabled={!changed}>
          {t('entities.page.save')}
        </Button>
        <span role="status" className="text-small text-muted">
          {say.isSuccess && !changed ? t('entities.page.saved') : null}
        </span>
      </div>
    </form>
  );
}

function PageSkeleton() {
  const { t } = useTranslation();
  return (
    <LoadingRegion label={t('entities.loading')}>
      <div className={COLUMNS}>
        <Panel title={t('entities.page.reasons')}>
          <SkeletonLines lines={5} />
        </Panel>
        <Panel title={t('entities.page.about')}>
          <SkeletonText className="w-2/3" />
          <Skeleton className="mt-3 h-10 w-full rounded-control" />
        </Panel>
      </div>
    </LoadingRegion>
  );
}
