/**
 * Whether the audit log is as Ámbar wrote it (S41), above its entries: in one line when it is,
 * and with each thing that is not when somebody changed it in the database.
 */
import {
  MAX_ACCEPT_REASON_LENGTH,
  isAuditAction,
  type RecordCheck as Check,
  type RecordEntry,
  type RecordFinding,
} from '@centinela/shared';
import { OctagonAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button } from '../../components/ui/Button';
import { TextArea } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { actionKey } from './audit-format';
import { useAcceptRecords, useCheckRecords, useRecordCheck } from './hooks';

export function RecordCheck() {
  const { t } = useTranslation();
  const format = useFormat();
  const { data: check } = useRecordCheck();
  const again = useCheckRecords();
  // The entries below are what one comes for: while this is not known nothing is said of it.
  if (check === undefined) return null;
  const { at, total, entries, since } = check;
  const lookAgain = (
    <Button size="sm" loading={again.isPending} onClick={() => again.mutate()}>
      {t(at === null ? 'auth.records.look' : 'auth.records.again')}
    </Button>
  );
  if (total > 0) return <Wrong check={check} action={lookAgain} />;
  const Icon = at === null ? ShieldQuestion : ShieldCheck;
  return (
    <div className="mb-4 flex flex-wrap items-start justify-between gap-x-6 gap-y-2 border-y border-line py-3">
      <div className="flex min-w-0 flex-1 basis-80 gap-2.5">
        <Icon
          aria-hidden="true"
          strokeWidth={1.75}
          className={at === null ? 'mt-0.5 size-5 text-muted' : 'mt-0.5 size-5 text-ok'}
        />
        <div className="min-w-0">
          <p className="font-bold text-fg">
            {t(at === null ? 'auth.records.never' : 'auth.records.fine')}
          </p>
          {at === null || since === null ? null : (
            <p className="mt-0.5 max-w-prose text-small text-muted">
              {t('auth.records.fineText', {
                count: entries,
                entries: format.number(entries),
                since: format.date(since),
                time: format.relative(at),
              })}
            </p>
          )}
        </div>
      </div>
      {lookAgain}
      {again.isError ? <ErrorState error={again.error} /> : null}
    </div>
  );
}

function Wrong({ check, action }: { check: Check; action: ReactNode }) {
  const { t } = useTranslation();
  const { found, total, otherSecret } = check;
  const [noting, setNoting] = useState(false);
  return (
    <section
      aria-labelledby="records-wrong"
      className="mb-4 rounded-panel border border-danger px-4 py-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
        <div className="flex min-w-0 flex-1 basis-80 gap-2.5">
          <OctagonAlert
            aria-hidden="true"
            strokeWidth={2}
            className="mt-0.5 size-5 shrink-0 text-danger"
          />
          <div className="min-w-0">
            <h3 id="records-wrong" className="font-bold text-fg">
              {t('auth.records.wrong', { count: total })}
            </h3>
            <p className="mt-0.5 max-w-prose text-muted">
              {t(otherSecret ? 'auth.records.otherSecret' : 'auth.records.wrongText')}
            </p>
          </div>
        </div>
        {action}
      </div>
      <ul className="mt-3 flex flex-col divide-y divide-line border-t border-line">
        {found.map((finding, index) => (
          // There is nothing in a finding that says which one it is; the list is never reordered.
          <li key={index} className="py-2.5">
            <Finding finding={finding} />
          </li>
        ))}
        {total > found.length ? (
          <li className="py-2.5 text-small text-muted">
            {t('auth.records.more', { count: total - found.length })}
          </li>
        ) : null}
      </ul>
      {noting ? (
        <TakeNote onCancel={() => setNoting(false)} />
      ) : (
        <Button className="mt-2" onClick={() => setNoting(true)}>
          {t('auth.records.accept')}
        </Button>
      )}
    </section>
  );
}

function Finding({ finding }: { finding: RecordFinding }) {
  const { t } = useTranslation();
  const format = useFormat();
  const time = (iso: string | null) =>
    iso === null ? t('auth.records.noTime') : format.dateTime(iso);
  switch (finding.what) {
    case 'changed':
      return (
        <>
          <p className="text-fg">{t('auth.records.changed', { time: time(finding.entry.at) })}</p>
          <Entry entry={finding.entry} now />
        </>
      );
    case 'unchecked':
      return (
        <>
          <p className="text-fg">{t('auth.records.unchecked', { time: time(finding.entry.at) })}</p>
          <Entry entry={finding.entry} now />
        </>
      );
    case 'added':
      return (
        <>
          <p className="text-fg">{t('auth.records.added', { time: time(finding.entry.at) })}</p>
          <Entry entry={finding.entry} />
        </>
      );
    case 'missing':
      return (
        <p className="text-fg">
          {t('auth.records.missing', { count: finding.entries, time: time(finding.at) })}
        </p>
      );
    case 'cut':
      return <p className="text-fg">{t('auth.records.cut', { time: time(finding.at) })}</p>;
  }
}

/** Who and what, as the database says it now: text that somebody else may have written. */
function Entry({ entry, now = false }: { entry: RecordEntry; now?: boolean }) {
  const { t } = useTranslation();
  const { by, action, case: caseId } = entry;
  return (
    <p className="mt-0.5 flex flex-wrap gap-x-2 text-small text-muted">
      {now ? <span>{t('auth.records.saysNow')}</span> : null}
      {by === null ? null : <span className="font-mono break-all">{by}</span>}
      {action === null ? null : (
        <span className="break-all">
          {isAuditAction(action) ? t(`auth.audit.actions.${actionKey(action)}`) : action}
        </span>
      )}
      {caseId === null ? null : (
        <Link
          to={`/cases/${encodeURIComponent(caseId)}`}
          className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
        >
          {t('auth.records.ofCase')}
        </Link>
      )}
    </p>
  );
}

function TakeNote({ onCancel }: { onCancel: () => void }) {
  const { t } = useTranslation();
  const accept = useAcceptRecords();
  const flight = useSingleFlight();
  const [reason, setReason] = useState('');
  const submit = (event: FormEvent) => {
    event.preventDefault();
    flight.run(() => accept.mutateAsync({ reason }));
  };
  return (
    <form onSubmit={submit} className="mt-2 flex max-w-prose flex-col gap-3">
      <TextArea
        label={t('auth.records.reason')}
        hint={t('auth.records.reasonHint')}
        value={reason}
        onChange={(event) => setReason(event.target.value)}
        maxLength={MAX_ACCEPT_REASON_LENGTH}
        rows={3}
        readOnly={flight.busy}
      />
      {accept.isError ? <ErrorState error={accept.error} /> : null}
      <div className="flex flex-wrap gap-2">
        <Button
          type="submit"
          variant="primary"
          loading={flight.busy}
          disabled={reason.trim() === ''}
        >
          {t('auth.records.note')}
        </Button>
        <Button variant="quiet" onClick={onCancel}>
          {t('auth.records.cancel')}
        </Button>
      </div>
    </form>
  );
}
