import { SOURCE_TYPES, type SourceType, type Status, type StatusProblem } from '@centinela/shared';
import { clsx } from 'clsx';
import { CircleAlert, OctagonAlert, ShieldCheck } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { useFormat } from '../../lib/format';
import { useRefusal } from '../../lib/refusal';
import { certificateGuide, copiesGuide, PRIVATE_REPORT_URL, SECRETS_GUIDE } from '../../lib/links';
import { losesSomething } from './says';

/** Whether it works, in the frame of the page: that it does, or what there is to look at. */
export function Answer({ status }: { status: Status }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { problems, version, startedAt, at, memory } = status;
  const fine = problems.length === 0;
  // Nothing is wrong, and nothing is being watched either (S43).
  const empty = fine && status.ingest.lastAt === null;
  return (
    <section
      aria-labelledby="health-answer"
      className="answer-frame px-3.5 py-4 sm:px-[22px] sm:py-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-1">
        <div className="flex items-start gap-3">
          {fine && !empty ? (
            <ShieldCheck
              aria-hidden="true"
              strokeWidth={1.6}
              className="mt-px size-6 shrink-0 text-ok"
            />
          ) : null}
          <div>
            <h2 id="health-answer" className="text-lead font-bold text-fg">
              {empty
                ? t('health.empty')
                : fine
                  ? t('health.fine')
                  : t('health.wrong', { count: problems.length })}
            </h2>
            {fine ? (
              <p className="mt-0.5 max-w-prose text-muted">
                {t(empty ? 'health.emptyHint' : 'health.fineHint')}
              </p>
            ) : null}
          </div>
        </div>
        <p className="text-small text-muted">
          {t('health.about', {
            version,
            time: format.span(Date.parse(at) - Date.parse(startedAt)),
            memory: format.bytes(memory),
          })}
        </p>
      </div>
      {fine ? null : (
        <ul className="mt-3">
          {problems.map((problem) => (
            <Problem key={problem.code} problem={problem} at={at} />
          ))}
        </ul>
      )}
    </section>
  );
}

function Problem({ problem, at }: { problem: StatusProblem; at: string }) {
  const { title, text, children, to, action } = useProblem(problem, at);
  const losing = losesSomething(problem);
  const Icon = losing ? OctagonAlert : CircleAlert;
  return (
    <li className="flex gap-3 border-t border-line py-3.5 last:pb-0">
      <Icon
        aria-hidden="true"
        strokeWidth={2}
        className={clsx('mt-0.5 size-5 shrink-0', losing ? 'text-danger' : 'text-warn')}
      />
      <div className="flex min-w-0 flex-1 flex-wrap items-start justify-between gap-x-6 gap-y-2">
        <div className="min-w-0 flex-1 basis-80">
          <h3 className="font-bold text-fg">{title}</h3>
          {text.map((sentence) => (
            <p key={sentence} className="mt-0.5 max-w-prose text-muted">
              {sentence}
            </p>
          ))}
          {children}
        </div>
        {to === undefined ? null : (
          <Link
            to={to}
            className="inline-flex min-h-7 items-center text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
          >
            {action}
          </Link>
        )}
      </div>
    </li>
  );
}

interface Said {
  title: string;
  text: readonly string[];
  children?: ReactNode;
  /** Where something can be done about it. */
  to?: string;
  action?: string;
}

function useProblem(problem: StatusProblem, at: string): Said {
  const { t, i18n } = useTranslation();
  const format = useFormat();
  const refusal = useRefusal();
  const names = (values: readonly string[]) =>
    format
      .list(values)
      .map(({ value }) => value)
      .join('');
  switch (problem.code) {
    case 'records_changed':
      return {
        title: t('health.problems.records_changed.title'),
        text: [t('health.problems.records_changed.text', { count: problem.entries })],
        to: '/security',
        action: t('health.problems.records_changed.action'),
      };
    case 'set_aside':
      return {
        title: t('health.problems.set_aside.title'),
        text: [
          t('health.problems.set_aside.text', {
            count: problem.times,
            when: format.relative(problem.at, Date.parse(at)),
          }),
          t('health.problems.set_aside.closed'),
          t('health.problems.set_aside.tell'),
        ],
        children: (
          <>
            <Logs more={problem.more}>
              {problem.logs.map(({ host, source }) => (
                <Log key={`${host}|${source}`} host={host} source={source} />
              ))}
            </Logs>
            <p className="mt-1">
              <ExternalLink href={PRIVATE_REPORT_URL}>
                {t('health.problems.set_aside.action')}
              </ExternalLink>
            </p>
          </>
        ),
      };
    case 'alerts_held':
      return {
        title: t('health.problems.alerts_held.title', { count: problem.alerts }),
        text: [t('health.problems.alerts_held.text', { count: problem.alerts })],
      };
    case 'work_stopped':
      return {
        title: t('health.problems.work_stopped.title'),
        text: [
          ...problem.works.map(({ work, since }) =>
            t(`health.problems.work_stopped.${work}`, {
              time: format.span(Date.parse(at) - Date.parse(since)),
            }),
          ),
          t('health.problems.work_stopped.text'),
        ],
      };
    case 'disk_full':
      return {
        title: t('health.problems.disk_full.title'),
        text: [
          t('health.problems.disk_low.room', {
            free: format.bytes(problem.disk.free),
            total: format.bytes(problem.disk.total),
          }),
          t('health.problems.disk_full.text'),
        ],
        to: '/hosts',
        action: t('health.problems.ingest_busy.action'),
      };
    case 'token_spent':
      return {
        title: t('health.problems.token_spent.title', { count: problem.names.length }),
        text: [t('health.problems.token_spent.text', { names: names(problem.names) })],
        to: '/hosts',
        action: t('health.problems.ingest_busy.action'),
      };
    case 'disk_low': {
      const { free, total, daysLeft } = problem.disk;
      const room = { free: format.bytes(free), total: format.bytes(total) };
      return {
        title: t('health.problems.disk_low.title'),
        text: [
          daysLeft === null
            ? t('health.problems.disk_low.room', room)
            : t('health.problems.disk_low.roomDays', { ...room, count: daysLeft }),
          t('health.problems.disk_low.text'),
        ],
      };
    }
    case 'ingest_busy':
      return {
        title: t('health.problems.ingest_busy.title'),
        text: [t('health.problems.ingest_busy.text', { count: problem.refused })],
        to: '/hosts',
        action: t('health.problems.ingest_busy.action'),
      };
    case 'collector_away':
      return {
        title: t('health.problems.collector_away.title'),
        text: [
          t('health.problems.collector_away.text', {
            time: format.span(Date.parse(at) - Date.parse(problem.since)),
          }),
          t('health.problems.collector_away.what'),
        ],
        to: '/hosts',
        action: t('health.problems.collector_away.action'),
      };
    case 'lines_unread':
      return {
        title: t('health.problems.lines_unread.title'),
        text: [t('health.problems.lines_unread.text')],
        children: (
          <Logs more={problem.more}>
            {problem.hosts.map(({ host, source, unread, lines, reason }) => (
              <Log key={`${host}|${source}`} host={host} source={source}>
                {t('health.problems.lines_unread.lines', {
                  unread: format.number(unread),
                  lines: format.number(lines),
                })}
                {reason === null ? null : (
                  <span className="text-small break-words text-muted">{refusal(reason)}</span>
                )}
              </Log>
            ))}
          </Logs>
        ),
        to: '/hosts',
        action: t('health.problems.lines_unread.action'),
      };
    case 'certificate_ending': {
      const ended = Date.parse(problem.endsAt) <= Date.parse(at);
      const time = format.relative(problem.endsAt, Date.parse(at));
      return {
        title: t(`health.problems.certificate_ending.${ended ? 'titleEnded' : 'title'}`),
        text: [
          t(`health.problems.certificate_ending.${ended ? 'textEnded' : 'text'}`, { time }),
          t('health.problems.certificate_ending.what'),
        ],
        children: (
          <p className="mt-1">
            <ExternalLink href={certificateGuide(i18n.resolvedLanguage)}>
              {t('health.problems.certificate_ending.action')}
            </ExternalLink>
          </p>
        ),
      };
    }
    case 'hosts_silent':
      return {
        title: t('health.problems.hosts_silent.title', { count: problem.hosts }),
        text: [t('health.problems.hosts_silent.text', { count: problem.hosts })],
        to: '/hosts',
        action: t('health.problems.hosts_silent.action'),
      };
    case 'hosts_late':
      return {
        title: t('health.problems.hosts_late.title'),
        text: [t('health.problems.hosts_late.text')],
        children: (
          <Logs more={problem.more}>
            {problem.hosts.map(({ host, source, lagSeconds }) => (
              <Log key={`${host}|${source}`} host={host} source={source}>
                {t(`health.problems.hosts_late.${lagSeconds < 0 ? 'early' : 'late'}`, {
                  time: format.span(Math.abs(lagSeconds) * 1000),
                })}
              </Log>
            ))}
          </Logs>
        ),
        to: '/hosts',
        action: t('health.problems.hosts_late.action'),
      };
    case 'connectors_failing':
      return {
        title: t('health.problems.connectors_failing.title', { count: problem.names.length }),
        text: [t('health.problems.connectors_failing.text', { names: names(problem.names) })],
        to: '/connectors',
        action: t('health.problems.connectors_failing.action'),
      };
    case 'notices_stuck':
      return {
        title: t('health.problems.notices_stuck.title'),
        text: [t('health.problems.notices_stuck.text', { names: names(problem.names) })],
        to: '/notifications',
        action: t('health.problems.notices_stuck.action'),
      };
    case 'archive_stuck':
      return {
        title: t('health.problems.archive_stuck.title'),
        text: [
          t('health.problems.archive_stuck.text', {
            time: format.span(Date.parse(at) - Date.parse(problem.since)),
          }),
        ],
        to: '/events',
        action: t('health.problems.archive_stuck.action'),
      };
    case 'copies_failing':
      return {
        title: t(`health.problems.copies_failing.${problem.why === null ? 'titleNone' : 'title'}`),
        text: [
          t(`health.problems.copies_failing.${problem.why ?? 'none'}`),
          problem.goodAt === null
            ? t('health.problems.copies_failing.noGood')
            : t('health.problems.copies_failing.good', {
                time: format.relative(problem.goodAt, Date.parse(at)),
              }),
        ],
        children: (
          <p className="mt-1">
            <ExternalLink href={copiesGuide(i18n.resolvedLanguage)}>
              {t('health.problems.copies_failing.action')}
            </ExternalLink>
          </p>
        ),
      };
    case 'secret_before': {
      const { names: settings } = problem;
      return {
        title: t('health.problems.secret_before.title', { count: settings.length }),
        text: [
          t('health.problems.secret_before.text', {
            count: settings.length,
            names: names(settings),
          }),
        ],
        children: (
          <p className="mt-1">
            <ExternalLink href={SECRETS_GUIDE}>
              {t('health.problems.secret_before.action')}
            </ExternalLink>
          </p>
        ),
      };
    }
  }
}

/** The logs of the hosts that something is wrong with, one on each line. */
function Logs({ more, children }: { more: number; children: ReactNode }) {
  const { t } = useTranslation();
  return (
    <ul className="mt-2 flex flex-col gap-1.5">
      {children}
      {more === 0 ? null : (
        <li className="text-small text-muted">{t('health.moreHosts', { count: more })}</li>
      )}
    </ul>
  );
}

const KNOWN: ReadonlySet<string> = new Set(SOURCE_TYPES);
const isKnown = (source: string): source is SourceType => KNOWN.has(source);

function Log({ host, source, children }: { host: string; source: string; children?: ReactNode }) {
  const { t } = useTranslation();
  return (
    <li className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 text-fg">
      {/* Its page has the lines that could not be read, and how late it is (S59). */}
      <Link
        to={`/hosts?host=${encodeURIComponent(host)}`}
        className="font-mono text-small break-all text-link underline decoration-line-strong underline-offset-3 hover:decoration-link"
      >
        {host}
      </Link>
      <span className="text-small text-muted">
        {isKnown(source) ? t(`sources.${source}`) : source}
      </span>
      {children}
    </li>
  );
}
