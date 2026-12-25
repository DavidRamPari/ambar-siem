/**
 * Audit log, newest first, filterable by action; every value is rendered as text. An
 * action this version does not know (written by a newer one, before a rollback) is shown
 * as it is stored, never dropped (S14-R10). Direction D (S50): a panel with the filter at
 * its top right, and cards on a phone.
 */
import {
  AUDIT_ACTIONS,
  auditActionSchema,
  isAuditAction,
  type AuditEntry,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { flattenPages } from '../../api/hooks';
import { Panel } from '../../components/ui/Panel';
import { Truncate } from '../../components/ui/Truncate';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { None } from '../../components/ui/None';
import { SelectField } from '../../components/ui/Fields';
import { LoadMore } from '../../components/ui/LoadMore';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { usePhone } from '../../lib/media';
import { RecordCheck } from './RecordCheck';
import { actionKey, formatDetails, keyOf, targetLink } from './audit-format';
import { useAuditLog } from './hooks';

export function AuditLogCard() {
  const { t } = useTranslation();
  const format = useFormat();
  const phone = usePhone();
  const [action, setAction] = useState('');
  const audit = useAuditLog({ action });
  const entries = flattenPages(audit.data);

  const actionText = (entry: AuditEntry) =>
    isAuditAction(entry.action) ? (
      t(`auth.audit.actions.${actionKey(entry.action)}`)
    ) : (
      <Truncate text={entry.action} mono className="max-w-[11rem]" />
    );
  const targetText = (entry: AuditEntry, className: string) => {
    const href = targetLink(entry);
    if (entry.target === null) return <None />;
    const text = <Truncate text={entry.target} mono className={className} />;
    return href ? (
      <Link
        to={href}
        className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
      >
        {text}
      </Link>
    ) : (
      text
    );
  };

  /** A program did it, with a key of the person (S41). */
  const keyText = (entry: AuditEntry, className: string) => {
    const key = keyOf(entry);
    return key === undefined ? null : (
      <Truncate
        text={t('auth.audit.withKey', { key })}
        className={clsx('text-small text-muted', className)}
      />
    );
  };

  // Fixed widths for the short columns; the details take what is left (S6 known gap).
  const columns: Array<Column<AuditEntry>> = [
    {
      id: 'at',
      header: t('auth.audit.at'),
      cell: (entry) => (
        <time dateTime={entry.at} title={format.dateTime(entry.at)}>
          {format.eventTime(entry.at)}
        </time>
      ),
      className: 'w-44 whitespace-nowrap',
    },
    {
      id: 'actor',
      header: t('auth.audit.actor'),
      cell: (entry) =>
        entry.actor ? (
          <>
            <Truncate text={entry.actor} mono className="max-w-[9rem]" />
            {keyText(entry, 'max-w-[9rem]')}
          </>
        ) : (
          <None />
        ),
      className: 'w-36',
    },
    {
      id: 'action',
      header: t('auth.audit.action'),
      cell: actionText,
      className: 'w-48 whitespace-nowrap',
    },
    {
      id: 'target',
      header: t('auth.audit.target'),
      cell: (entry) => <span className="block">{targetText(entry, 'max-w-[13rem]')}</span>,
      className: 'hidden @3xl:table-cell w-56 min-w-[8rem]',
    },
    {
      id: 'ip',
      header: t('auth.audit.ip'),
      cell: (entry) =>
        entry.ip ? (
          <span className="font-mono text-small whitespace-nowrap">{entry.ip}</span>
        ) : (
          <None feminine />
        ),
      className: 'hidden @2xl:table-cell w-36',
    },
    {
      id: 'details',
      header: t('auth.audit.details'),
      cell: (entry) => {
        const details = formatDetails(entry);
        return details ? <Truncate text={details} mono /> : <None />;
      },
      className: 'hidden @5xl:table-cell w-full max-w-0',
    },
  ];

  return (
    <Panel
      title={t('auth.audit.title')}
      aside={
        <span className="flex items-center gap-2">
          <span aria-hidden="true">{t('auth.audit.filter')}</span>
          <SelectField
            hideLabel
            label={t('auth.audit.filter')}
            value={action}
            onChange={(event) => {
              const parsed = auditActionSchema.safeParse(event.target.value);
              setAction(parsed.success ? parsed.data : '');
            }}
            options={[
              { value: '', label: t('common.all') },
              ...AUDIT_ACTIONS.map((value) => ({
                value,
                label: t(`auth.audit.actions.${actionKey(value)}`),
              })),
            ]}
          />
        </span>
      }
    >
      <p className="-mt-1 mb-3 text-small text-muted">{t('auth.audit.description')}</p>
      <RecordCheck />
      {audit.data === undefined ? (
        audit.isError ? (
          <ErrorState error={audit.error} onRetry={() => audit.refetch()} />
        ) : (
          <TableSkeleton columns={columns} rows={5} label={t('auth.audit.loading')} />
        )
      ) : (
        <>
          {audit.isRefetchError ? (
            <RefreshFailed error={audit.error} onRetry={() => audit.refetch()} />
          ) : null}
          <Updating active={audit.isPlaceholderData}>
            {entries.length === 0 ? (
              <EmptyState title={t('auth.audit.empty')} description={t('auth.audit.emptyHint')} />
            ) : (
              <>
                <div className="-mx-4 max-sm:mx-0 [&_th]:bg-raised">
                  <DataTable
                    caption={t('auth.audit.title')}
                    columns={columns}
                    rows={entries}
                    getRowId={(entry) => entry.id}
                    rowLabel={(entry) => `${entry.action} ${entry.actor ?? ''}`}
                    className={
                      phone
                        ? 'gap-0! divide-y divide-line [&>li>div]:rounded-none [&>li>div]:border-0 [&>li>div]:bg-transparent [&>li>div]:px-0'
                        : undefined
                    }
                    renderCard={(entry) => (
                      <span className="flex items-start justify-between gap-3">
                        <span className="flex min-w-0 flex-col gap-0.5">
                          <span className="font-bold text-fg">{actionText(entry)}</span>
                          <span className="flex min-w-0 flex-wrap items-baseline gap-x-3 text-small text-muted">
                            {entry.actor ? (
                              <Truncate text={entry.actor} mono className="max-w-[8rem]" />
                            ) : null}
                            {keyText(entry, 'max-w-[12rem]')}
                            {entry.target ? targetText(entry, 'max-w-[12rem]') : null}
                          </span>
                        </span>
                        <time
                          dateTime={entry.at}
                          title={format.dateTime(entry.at)}
                          className="shrink-0 font-mono text-small text-muted"
                        >
                          {format.shortDateTime(entry.at)}
                        </time>
                      </span>
                    )}
                  />
                </div>
                <LoadMore
                  hasMore={audit.hasNextPage}
                  loading={audit.isFetchingNextPage}
                  failed={audit.isFetchNextPageError}
                  onLoadMore={() => void audit.fetchNextPage({ cancelRefetch: false })}
                  shown={entries.length}
                />
              </>
            )}
          </Updating>
        </>
      )}
    </Panel>
  );
}
