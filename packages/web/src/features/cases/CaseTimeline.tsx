/**
 * What happened in a case, from the first to the last (S33): its alerts when each thing
 * happened, and among them what people did and said. Nothing of it is changed afterwards.
 */
import type { Alert, AlertStatus, CaseEntry } from '@centinela/shared';
import {
  ArrowRightLeft,
  CircleCheckBig,
  FolderMinus,
  FolderOpen,
  FolderPlus,
  MessageSquare,
  Pencil,
  RotateCcw,
  X,
  type LucideIcon,
} from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { StatusBadge } from '../../components/ui/Badges';
import { Button } from '../../components/ui/Button';
import { useFormat } from '../../lib/format';
import { AlertLine, MARKED } from './parts';
import { inOrder, rowsOf } from './steps';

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
              <Row key={row.alert.id} at={row.at} newDay={newDay}>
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

function Row({ at, newDay, children }: { at: string; newDay: boolean; children: ReactNode }) {
  const format = useFormat();
  return (
    <li className="grid grid-cols-1 gap-x-4 gap-y-1 border-t border-line py-3 first:border-t-0 first:pt-0 last:pb-0 sm:grid-cols-[7.5rem_minmax(0,1fr)]">
      <time
        dateTime={at}
        title={format.dateTime(at)}
        className="flex flex-wrap gap-x-2.5 pt-px font-mono text-small text-muted sm:flex-col sm:flex-nowrap"
      >
        <span>{format.timeWithSeconds(at)}</span>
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
  return (
    <div className="flex items-start justify-between gap-3">
      <AlertLine
        alert={alert}
        aside={alert.status === usual ? null : <StatusBadge status={alert.status} />}
      />
      {onRemove ? (
        <button
          type="button"
          aria-label={t('cases.timeline.remove', { title: alert.ruleTitle })}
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

function EntryStep({ entry: { by, action } }: { entry: CaseEntry }) {
  const { t } = useTranslation();
  const who = { by };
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
  const line = (Icon: LucideIcon, text: string, more?: ReactNode) => (
    <div className={MARKED}>
      <span className="flex h-[1lh] items-center">
        <Icon aria-hidden="true" strokeWidth={1.8} className="size-4 text-accent-text" />
      </span>
      <div className="min-w-0">
        <p className="font-semibold break-words text-fg">{text}</p>
        {more}
      </div>
    </div>
  );
  switch (action?.kind) {
    case 'opened':
      return line(
        FolderOpen,
        action.alerts === 0
          ? t('cases.did.opened', who)
          : t('cases.did.openedWith', { ...who, count: action.alerts }),
      );
    case 'comment':
      return line(MessageSquare, t('cases.did.comment', who), said(action.text));
    case 'added':
      return line(
        FolderPlus,
        t('cases.did.added', { ...who, count: action.alerts.count }),
        moved(action.alerts),
      );
    case 'removed':
      return line(
        FolderMinus,
        t('cases.did.removed', { ...who, count: action.alerts.count }),
        moved(action.alerts),
      );
    case 'owner':
      return line(
        ArrowRightLeft,
        action.to === null
          ? t('cases.did.left', who)
          : action.to === by
            ? t('cases.did.took', who)
            : t('cases.did.gave', { ...who, to: action.to }),
      );
    case 'title':
      return line(Pencil, t('cases.did.title', { ...who, title: action.to }));
    case 'closed':
      return line(
        CircleCheckBig,
        t('cases.did.closed', { ...who, resolution: t(`resolutions.${action.resolution}`) }),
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
      return line(RotateCcw, t('cases.did.reopened', who));
    case undefined:
      return line(Pencil, t('cases.did.unknown', who));
  }
}
