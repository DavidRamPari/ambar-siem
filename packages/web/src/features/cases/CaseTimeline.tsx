/**
 * What happened in a case, from the first to the last (S33): its alerts when each thing
 * happened, and among them what people did and said. Nothing of it is changed afterwards.
 */
import type { Alert, AlertStatus, CaseEntry } from '@centinela/shared';
import {
  ArrowRightLeft,
  Ban,
  CircleCheckBig,
  CircleX,
  FolderMinus,
  FolderOpen,
  FolderPlus,
  ListChecks,
  ListPlus,
  MessageSquare,
  Pencil,
  RotateCcw,
  Sparkles,
  ThumbsUp,
  X,
  Zap,
  type LucideIcon,
} from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { StatusBadge } from '../../components/ui/Badges';
import { Button } from '../../components/ui/Button';
import { Truncate } from '../../components/ui/Truncate';
import { useFormat } from '../../lib/format';
import { didText } from './did';
import { AlertLine, MARKED } from './parts';
import { inOrder, rowsOf } from './steps';
import { useTitles } from '../rules/titles';

export function CaseTimeline({
  alerts,
  entries,
  usual,
  onRemove,
}: {
  alerts: readonly Alert[];
  entries: readonly CaseEntry[];
  /** How its alerts are when there is nothing to say of it; the others say how they are. */
  usual: AlertStatus;
  /** Takes an alert out of the case; absent when nobody can. */
  onRemove?: ((alert: Alert) => void) | undefined;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  /** The groups of alerts that somebody asked to see whole, by their first one. */
  const [opened, setOpened] = useState<ReadonlySet<string>>(new Set());
  const rows = rowsOf(inOrder(alerts, entries), opened);
  return (
    <ol aria-label={t('cases.timeline.title')} className="flex flex-col">
      {rows.map((row, i) => {
        const before = rows[i - 1];
        // The day is said when it is another one.
        const newDay = before === undefined || format.date(before.at) !== format.date(row.at);
        switch (row.kind) {
          case 'alert':
            return (
              <Row key={row.alert.id} at={row.at} until={row.alert.lastSeen} newDay={newDay}>
                <AlertStep alert={row.alert} usual={usual} onRemove={onRemove} />
              </Row>
            );
          case 'entry':
            return (
              <Row key={row.entry.id} at={row.at} newDay={newDay}>
                <EntryStep entry={row.entry} />
              </Row>
            );
          case 'more':
            return (
              <li key={`more ${row.of}`} className="border-t border-line py-2.5 sm:pl-[8.5rem]">
                <Button
                  size="sm"
                  variant="quiet"
                  className="-ml-2.5"
                  onClick={() => setOpened(new Set(opened).add(row.of))}
                >
                  {t('cases.timeline.more', { count: row.count })}
                </Button>
              </li>
            );
        }
      })}
    </ol>
  );
}

/**
 * When the last of it was, for what took a while. "Somebody got in after many wrong passwords"
 * beside the time of the first password alone read as the time at which they got in (S92).
 */
export function Until({ from, until }: { from: string; until: string }) {
  const { t } = useTranslation();
  const format = useFormat();
  const sameDay = format.date(from) === format.date(until);
  const time = format.timeWithSeconds(until);
  if (sameDay && time === format.timeWithSeconds(from)) return null;
  return (
    <span className="whitespace-nowrap">
      {t('cases.timeline.until', { time: sameDay ? time : format.dateTime(until) })}
    </span>
  );
}

function Row({
  at,
  until,
  newDay,
  children,
}: {
  at: string;
  until?: string;
  newDay: boolean;
  children: ReactNode;
}) {
  const format = useFormat();
  return (
    <li className="grid grid-cols-1 gap-x-4 gap-y-1 border-t border-line py-3 first:border-t-0 first:pt-0 last:pb-0 sm:grid-cols-[7.5rem_minmax(0,1fr)]">
      <time
        dateTime={at}
        title={format.dateTime(at)}
        className="flex flex-wrap gap-x-2.5 pt-px font-mono text-small text-muted sm:flex-col sm:flex-nowrap"
      >
        <span>{format.timeWithSeconds(at)}</span>
        {until === undefined ? null : <Until from={at} until={until} />}
        {newDay ? <span className="whitespace-nowrap">{format.date(at)}</span> : null}
      </time>
      <div className="min-w-0">{children}</div>
    </li>
  );
}

function AlertStep({
  alert,
  usual,
  onRemove,
}: {
  alert: Alert;
  usual: AlertStatus;
  onRemove?: ((alert: Alert) => void) | undefined;
}) {
  const { t } = useTranslation();
  const titles = useTitles();
  return (
    <div className="flex items-start justify-between gap-3">
      <AlertLine
        alert={alert}
        aside={alert.status === usual ? null : <StatusBadge status={alert.status} />}
      />
      {onRemove ? (
        <button
          type="button"
          aria-label={t('cases.timeline.remove', { title: titles.ofAlert(alert) })}
          title={t('cases.timeline.removeShort')}
          onClick={() => onRemove(alert)}
          className="-my-1 grid size-8 shrink-0 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:bg-pressed"
        >
          <X aria-hidden="true" strokeWidth={1.75} className="size-4" />
        </button>
      ) : null}
    </div>
  );
}

function EntryStep({ entry }: { entry: CaseEntry }) {
  const { t } = useTranslation();
  const { action } = entry;
  const said = (text: string) => (
    // What somebody wrote or pasted: plain text, with its line breaks.
    <p className="mt-1.5 rounded-control border border-line bg-bg px-3 py-2 break-words whitespace-pre-wrap text-fg">
      {text}
    </p>
  );
  const moved = ({ count, first }: { count: number; first: { id: string; title: string }[] }) => (
    <p className="text-small break-words text-muted">
      {first.map(({ title }) => title).join(', ')}
      {count > first.length ? ` ${t('cases.more', { count: count - first.length })}` : ''}
    </p>
  );
  const line = (Icon: LucideIcon, more?: ReactNode) => (
    <div className={MARKED}>
      <span className="flex h-[1lh] items-center">
        <Icon aria-hidden="true" strokeWidth={1.8} className="size-4 text-accent-text" />
      </span>
      <div className="min-w-0">
        <p className="font-semibold break-words text-fg">{didText(t, entry)}</p>
        {entry.key === undefined ? null : (
          <p className="text-small break-words text-muted">
            {t('auth.audit.withKey', { key: entry.key })}
          </p>
        )}
        {more}
      </div>
    </div>
  );
  switch (action?.kind) {
    case 'opened':
      return line(FolderOpen);
    case 'comment':
      return line(MessageSquare, said(action.text));
    case 'added':
      return line(FolderPlus, moved(action.alerts));
    case 'removed':
      return line(FolderMinus, moved(action.alerts));
    case 'owner':
      return line(ArrowRightLeft);
    case 'closed':
      return line(
        CircleCheckBig,
        <>
          {said(action.summary)}
          {action.alerts > 0 ? (
            <p className="mt-1.5 text-small text-muted">
              {t('cases.did.closedAlerts', { count: action.alerts })}
            </p>
          ) : null}
        </>,
      );
    case 'reopened':
      return line(RotateCcw);
    case 'tasks': {
      const more = action.count - action.first.length;
      return line(
        ListPlus,
        // They are whole in the tasks of the case: here, a line for each.
        <ul className="text-muted">
          {action.first.map((text, i) => (
            <li key={i} className="min-w-0">
              <Truncate text={text} />
            </li>
          ))}
          {more > 0 ? <li>{t('cases.more', { count: more })}</li> : null}
        </ul>,
      );
    }
    case 'task':
      return line(
        ListChecks,
        <>
          <p className="break-words text-fg">{action.text}</p>
          {action.note === null ? null : said(action.note)}
        </>,
      );
    case 'asked':
      return line(Zap, said(action.reason));
    case 'approved':
      return line(ThumbsUp);
    case 'rejected':
      return line(Ban, action.note === null ? null : said(action.note));
    case 'ran':
      return action.state === 'done'
        ? line(CircleCheckBig)
        : line(
            CircleX,
            action.error === null ? null : <p className="text-muted">{t('cases.runs.byHand')}</p>,
          );
    case 'summary':
      return line(
        Sparkles,
        <>
          {said(action.text)}
          <p className="mt-1.5 text-small text-muted">{t('cases.summary.check')}</p>
        </>,
      );
    case 'title':
    case undefined:
      return line(Pencil);
  }
}
