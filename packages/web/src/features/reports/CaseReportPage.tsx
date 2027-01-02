/**
 * The report of a case (S35): what happened, who it was about, what was found and done, and the
 * evidence, for whoever has to be told or has to keep it. It is made to be printed.
 */
import {
  evidenceFileName,
  type AddressFacts,
  type Case,
  type CaseReport,
  type Detection,
  type Evidence,
  type Involved,
  type KnownThreat,
  type NormalizedEvent,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { ChevronRight, Download } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router';
import { z } from 'zod';
import { ApiError } from '../../api/client';
import { SeverityBadge } from '../../components/ui/Badges';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { LoadingRegion, SkeletonLines } from '../../components/ui/Skeleton';
import { EmptyState, ErrorState } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { ownTimeZone } from '../../lib/time-zone';
import { TechniqueList } from '../attack/TechniqueList';
import { useCan } from '../auth/hooks';
import { Until } from '../cases/CaseTimeline';
import { didText, writtenIn } from '../cases/did';
import { casePath, personName } from '../cases/links';
import { useCountryName } from '../entities/country-name';
import { CountryCredit } from '../entities/parts';
import { eventExcerpt } from '../events/gist';
import { useTitles } from '../rules/titles';
import { evidenceUrl, useCaseReport } from './hooks';
import { saysOfCase } from './says';
import { OwnWords, PrintButton, RulesBy, Sheet, SheetHeading, SheetSection } from './Sheet';
import { reportSteps, type ReportStep } from './steps';

const idSchema = z.uuid();
const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';
/** What a log or a person wrote: whole, whatever it has inside. */
const AS_WRITTEN = 'break-words whitespace-pre-wrap [overflow-wrap:anywhere] text-fg';

export default function CaseReportPage() {
  const { t } = useTranslation();
  const id = idSchema.safeParse(useParams().id);
  return id.success ? (
    <ReportById key={id.data} id={id.data} />
  ) : (
    <EmptyState title={t('cases.notFound')} />
  );
}

function ReportById({ id }: { id: string }) {
  const { t } = useTranslation();
  const report = useCaseReport(id);
  const can = useCan('analyst');
  const found = report.data;
  const gone = report.error instanceof ApiError && report.error.status === 404;
  useDocumentTitle(
    found
      ? t('reports.case.documentTitle', { number: found.case.number })
      : t(gone ? 'cases.notFound' : 'reports.case.kind'),
  );
  if (gone) return <EmptyState title={t('cases.notFound')} />;
  return (
    <section>
      <div className="mx-auto mb-4 flex max-w-[860px] flex-wrap items-center justify-between gap-3 print:hidden">
        <nav aria-label={t('common.breadcrumb')} className="text-small text-muted">
          <ol className="flex flex-wrap items-center gap-1.5">
            <Crumb>
              <Link to="/cases" className={LINK}>
                {t('cases.title')}
              </Link>
            </Crumb>
            <Crumb after>
              <Link to={casePath(id)} className={LINK}>
                {found ? <span className="font-mono">{found.case.number}</span> : t('cases.one')}
              </Link>
            </Crumb>
            <Crumb after>
              <span aria-current="page">{t('reports.case.link')}</span>
            </Crumb>
          </ol>
        </nav>
        {found ? (
          <div className="flex flex-wrap items-center gap-2">
            {can && found.evidence.events > 0 ? (
              <a
                href={evidenceUrl(id)}
                download={evidenceFileName(found.case.number)}
                className="inline-flex h-10 items-center gap-2 rounded-control border border-line-strong px-3.5 font-semibold text-fg transition-colors duration-100 hover:border-line-hover hover:bg-hover active:translate-y-px active:bg-pressed"
              >
                <Download aria-hidden="true" strokeWidth={1.75} className="size-4" />
                {t('reports.case.download')}
              </a>
            ) : null}
            <PrintButton />
          </div>
        ) : null}
      </div>
      {found ? (
        <CaseSheet report={found} />
      ) : report.isError ? (
        <ErrorState error={report.error} onRetry={() => report.refetch()} />
      ) : (
        <LoadingRegion
          label={t('reports.loading')}
          className="mx-auto max-w-[860px] rounded-panel border border-line bg-raised px-5 py-6 sm:px-12 sm:py-10"
        >
          <SkeletonLines lines={14} />
        </LoadingRegion>
      )}
    </section>
  );
}

function Crumb({ after = false, children }: { after?: boolean; children: ReactNode }) {
  return (
    <li className="flex items-center gap-1.5">
      {after ? <ChevronRight aria-hidden="true" strokeWidth={2} className="size-3.5" /> : null}
      {children}
    </li>
  );
}

function CaseSheet({ report }: { report: CaseReport }) {
  const { t } = useTranslation();
  const format = useFormat();
  const titles = useTitles();
  const { case: found, detections, involved, evidence } = report;
  const outcome = (resolution: NonNullable<Case['resolution']>) =>
    t(`reports.outcomes.${resolution}`);
  return (
    <Sheet
      kind={t('reports.case.kind')}
      title={found.title}
      about={
        <p className="mt-2 flex flex-wrap items-baseline gap-x-5 gap-y-1 text-muted">
          <span>{t('reports.case.number', { number: found.number })}</span>
          {found.level === null ? null : <SeverityBadge level={found.level} size="lg" />}
          <span className="font-semibold text-fg">
            {found.resolution === null
              ? t('reports.case.notEnded')
              : t('reports.case.endedAs', { outcome: outcome(found.resolution) })}
          </span>
        </p>
      }
      at={report.at}
      timeZone={ownTimeZone()}
      byAi={detections.some(({ explained }) => explained?.byAi)}
    >
      <SheetSection title={t('reports.case.what')}>
        {found.summary === null ? (
          <>
            <OwnWords hint={t('reports.case.ownHint')} />
            {saysOfCase(report, t, format).map((sentence) => (
              <p key={sentence} className="mb-1.5 max-w-[70ch] break-words text-fg">
                {sentence}
              </p>
            ))}
            <p className="text-muted">{t('reports.case.still')}</p>
          </>
        ) : (
          <p className={AS_WRITTEN}>{found.summary}</p>
        )}
        <Facts found={found} />
      </SheetSection>
      <SheetSection title={t('reports.case.timeline')}>
        <ol className="flex flex-col">
          {reportSteps(report.alerts, report.entries, titles.ofAlert).map((step, i, steps) => (
            <Step
              key={step.kind === 'entry' ? step.entry.id : `${step.ruleId} ${step.at}`}
              step={step}
              before={steps[i - 1]?.at}
              outcome={outcome}
            />
          ))}
        </ol>
      </SheetSection>
      {involved.items.length > 0 ? (
        <SheetSection title={t('reports.case.involved')}>
          <InvolvedList involved={involved} />
          <CountryCredit source={involved.countries} className="mt-3" />
        </SheetSection>
      ) : null}
      <SheetSection title={t('reports.case.found')}>
        {detections.length === 0 ? (
          <p className="text-muted">{t('reports.case.nothing')}</p>
        ) : (
          <ol className="flex flex-col">
            {detections.map((detection) => (
              <Found key={detection.ruleId} detection={detection} />
            ))}
          </ol>
        )}
        {report.moreRules > 0 ? (
          <p className="mt-4 text-muted">
            {t('reports.case.moreRules', { count: report.moreRules })}
          </p>
        ) : null}
      </SheetSection>
      <SheetSection title={t('reports.case.evidence')} together>
        <EvidenceFile evidence={evidence} number={found.number} />
      </SheetSection>
      <RulesBy rules={detections} />
    </Sheet>
  );
}

/** When each thing happened, how long after the first alert, and who has it. */
function Facts({ found }: { found: Case }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { firstAlertAt, openedAt, openedBy, closedAt, closedBy, owner } = found;
  const when = (iso: string, by: string) => {
    const after = firstAlertAt === null ? 0 : Date.parse(iso) - Date.parse(firstAlertAt);
    const date = format.dateTime(iso);
    return after < 1000
      ? t('reports.case.by', { date, by })
      : t('reports.case.byAfter', { date, by, span: format.span(after) });
  };
  return (
    <DescriptionList
      className="mt-5"
      items={[
        ...(firstAlertAt === null
          ? []
          : [{ term: t('reports.case.first'), value: format.dateTime(firstAlertAt) }]),
        { term: t('reports.case.opened'), value: when(openedAt, openedBy) },
        ...(closedAt === null || closedBy === null
          ? []
          : [{ term: t('reports.case.closed'), value: when(closedAt, closedBy) }]),
        {
          term: t('reports.case.owner'),
          value: owner === null ? t('cases.nobody') : personName(owner),
        },
      ]}
    />
  );
}

function InvolvedList({ involved: { items, more, threats } }: Pick<CaseReport, 'involved'>) {
  const { t } = useTranslation();
  const lists = (name: string) =>
    threats.filter(({ kind, seen }) => kind === 'address' && seen === name);
  const others = threats.filter(
    ({ seen }) => !items.some(({ kind, name }) => kind === 'address' && name === seen),
  );
  const rows = (['host', 'user', 'address'] as const).flatMap((kind) => {
    const own = items.filter((item) => item.kind === kind);
    if (own.length === 0) return [];
    return {
      term: t(`reports.case.kinds.${kind}`),
      value: (
        <ul className="flex flex-col gap-1">
          {own.map((item) => (
            <li key={item.name}>
              <InvolvedOne item={item} threats={kind === 'address' ? lists(item.name) : []} />
            </li>
          ))}
          {more[kind] > 0 ? (
            <li className="text-muted">{t('cases.more', { count: more[kind] })}</li>
          ) : null}
        </ul>
      ),
    };
  });
  return (
    <DescriptionList
      items={[
        ...rows,
        ...(others.length === 0
          ? []
          : [
              {
                term: t('reports.case.threats'),
                value: (
                  <ul className="flex flex-col gap-1">
                    {others.map(({ seen, list }) => (
                      <li key={`${seen} ${list.id}`}>
                        <span className="font-mono [overflow-wrap:anywhere]">{seen}</span>{' '}
                        <span className="text-muted">
                          {t('reports.case.inList', { list: list.name })}
                        </span>
                      </li>
                    ))}
                  </ul>
                ),
              },
            ]),
      ]}
    />
  );
}

function InvolvedOne({ item, threats }: { item: Involved; threats: readonly KnownThreat[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  const countryOf = useCountryName();
  const { name, importance, owner, address, alerts } = item;
  const facts = [
    ...(importance === 'normal' ? [] : [t(`entities.importanceTag.${importance}`).toLowerCase()]),
    ...(owner === null ? [] : [t('reports.case.ofOwner', { owner })]),
    ...(address === null ? [] : placeOf(address)),
    ...threats.map(({ list }) => t('reports.case.inList', { list: list.name })),
    t('cases.alerts', { count: alerts, value: format.number(alerts) }),
  ];
  /** Its country, or the network of one that is not of the internet. */
  function placeOf({ country, network }: AddressFacts): string[] {
    if (country !== null) return [countryOf(country)];
    return network === 'public' ? [] : [t(`entities.networks.${network}`).toLowerCase()];
  }
  return (
    <span className="flex flex-wrap items-baseline gap-x-3">
      <span className="font-mono [overflow-wrap:anywhere] text-fg">{name}</span>
      <span className="text-muted">{facts.join(', ')}</span>
    </span>
  );
}

function Found({ detection }: { detection: Detection }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { title, level, alerts, matches, kept, events, hosts, explained } = detection;
  const { firstSeen, lastSeen } = detection;
  const [first, second, ...last] = events;
  const more = kept - events.length;
  return (
    // One with a few events goes whole: a single line of it was left alone on the next page.
    <li
      className={clsx(
        'border-t border-line py-5 first:border-t-0 first:pt-0 last:pb-0',
        events.length <= 3 && 'break-inside-avoid',
      )}
    >
      <div className="break-inside-avoid">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <SheetHeading below={2} className="min-w-0 font-bold break-words text-fg">
            {title}
          </SheetHeading>
          <SeverityBadge level={level} />
        </div>
        {explained === null ? null : (
          <p className="mt-1 max-w-[70ch] break-words text-fg">{explained.text}</p>
        )}
        <p className="mt-2 flex flex-wrap gap-x-4 gap-y-0.5 text-small text-muted">
          <span>
            <time dateTime={firstSeen}>{format.dateTime(firstSeen)}</time>
            {lastSeen === firstSeen ? null : (
              <>
                {' – '}
                <time dateTime={lastSeen}>
                  {format.date(lastSeen) === format.date(firstSeen)
                    ? format.timeWithSeconds(lastSeen)
                    : format.dateTime(lastSeen)}
                </time>
              </>
            )}
          </span>
          <span>{t('cases.alerts', { count: alerts, value: format.number(alerts) })}</span>
          {matches === alerts ? null : (
            <span>
              {t('reports.case.matches', { count: matches, value: format.number(matches) })}
            </span>
          )}
          {hosts.length === 0 ? null : (
            <span className="font-mono [overflow-wrap:anywhere]">{hosts.join(', ')}</span>
          )}
        </p>
      </div>
      {detection.techniques.length === 0 ? null : (
        <div className="mt-3 text-small">
          <TechniqueList techniques={detection.techniques} tactics={[]} />
        </div>
      )}
      {events.length === 0 ? (
        <p className="mt-3 text-small text-muted">{t('reports.case.noEvents')}</p>
      ) : (
        <ol className="mt-3 flex flex-col gap-1.5 border-l-2 border-line-strong pl-3">
          {[first, second].map((event) =>
            event === undefined ? null : <Line key={event.id} event={event} />,
          )}
          {more > 0 ? (
            <li className="text-small text-muted">
              {t('reports.case.moreEvents', { count: more, value: format.number(more) })}
            </li>
          ) : null}
          {last.map((event) => (
            <Line key={event.id} event={event} />
          ))}
        </ol>
      )}
    </li>
  );
}

/** Log content is whatever an attacker wants to write: plain text, never markup. */
function Line({ event }: { event: NormalizedEvent }) {
  const format = useFormat();
  return (
    <li className="grid break-inside-avoid grid-cols-1 gap-x-3 sm:grid-cols-[7.5rem_minmax(0,1fr)] print:grid-cols-[7.5rem_minmax(0,1fr)]">
      <time dateTime={event.ts} className="font-mono text-caption text-muted">
        {format.timeWithSeconds(event.ts)}
      </time>
      <span className="font-mono text-caption [overflow-wrap:anywhere] text-fg">
        {eventExcerpt(event)}
      </span>
    </li>
  );
}

function Step({
  step,
  before,
  outcome,
}: {
  step: ReportStep;
  /** When the one before it happened: the day is said when it is another one. */
  before: string | undefined;
  outcome: (resolution: NonNullable<Case['resolution']>) => string;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const newDay = before === undefined || format.date(before) !== format.date(step.at);
  const written = step.kind === 'entry' ? writtenIn(step.entry.action) : [];
  return (
    <li className="grid break-inside-avoid grid-cols-1 gap-x-4 border-t border-line py-2 first:border-t-0 first:pt-0 last:pb-0 sm:grid-cols-[13rem_minmax(0,1fr)] print:grid-cols-[13rem_minmax(0,1fr)]">
      <time
        dateTime={step.at}
        className="flex justify-between gap-3 text-muted max-sm:justify-start"
      >
        <span className="whitespace-nowrap">{newDay ? format.date(step.at) : ''}</span>
        <span className="flex flex-col items-end font-mono max-sm:flex-row max-sm:gap-2">
          <span>{format.timeWithSeconds(step.at)}</span>
          {step.kind === 'alerts' ? <Until from={step.at} until={step.until} /> : null}
        </span>
      </time>
      <div className="min-w-0">
        {step.kind === 'alerts' ? (
          <p className="break-words text-fg">
            <span className="font-semibold">{step.title}</span>
            {step.hosts.length === 0 ? null : (
              <span className="font-mono text-small [overflow-wrap:anywhere] text-muted">
                {' '}
                {step.hosts.join(', ')}
              </span>
            )}
            {step.count === 1 ? null : (
              <span className="text-muted">
                {' '}
                {t('cases.alerts', { count: step.count, value: format.number(step.count) })}
              </span>
            )}
          </p>
        ) : (
          <>
            <p className="break-words text-fg">{didText(t, step.entry, outcome)}</p>
            {written.length > 0 ? (
              <div className="mt-1 flex flex-col gap-1 border-l-2 border-line-strong pl-3">
                {written.map((text, i) => (
                  // Two tasks can say the same.
                  <p key={i} className={AS_WRITTEN}>
                    {text}
                  </p>
                ))}
              </div>
            ) : null}
          </>
        )}
      </div>
    </li>
  );
}

function EvidenceFile({ evidence, number }: { evidence: Evidence; number: number }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { events, bytes, sha256, missing } = evidence;
  const file = evidenceFileName(number);
  const gone =
    missing === 0 ? null : (
      <p className="mt-2 text-fg">
        {t('reports.case.missing', { count: missing, value: format.number(missing) })}
      </p>
    );
  if (events === 0) {
    return (
      <>
        <p className="text-muted">{t('reports.case.noFile')}</p>
        {gone}
      </>
    );
  }
  return (
    <div className="break-inside-avoid">
      <p className="text-fg">
        {t('reports.case.file', {
          count: events,
          value: format.number(events),
          size: format.bytes(bytes),
        })}
      </p>
      {gone}
      <DescriptionList
        className="mt-4"
        items={[
          { term: t('reports.case.fileName'), value: <Exactly>{file}</Exactly> },
          { term: t('reports.case.sha256'), value: <Exactly>{sha256}</Exactly> },
        ]}
      />
      <p className="mt-5 max-w-[70ch] text-fg">{t('reports.case.check')}</p>
      <DescriptionList
        className="mt-3"
        items={[
          { term: t('reports.case.linux'), value: <Exactly>{`sha256sum ${file}`}</Exactly> },
          { term: t('reports.case.macos'), value: <Exactly>{`shasum -a 256 ${file}`}</Exactly> },
          { term: t('reports.case.windows'), value: <Exactly>{`Get-FileHash ${file}`}</Exactly> },
        ]}
      />
    </div>
  );
}

/** What has to be the same to the letter. */
function Exactly({ children }: { children: string }) {
  return <span className="font-mono text-small [overflow-wrap:anywhere]">{children}</span>;
}
