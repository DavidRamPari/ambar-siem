import { useTranslation } from 'react-i18next';
import type { ReactNode } from 'react';
import { CodeBlock } from '../components/ui/CodeBlock';
import { CopyTextButton } from '../components/ui/CopyButton';
import { DataTable, type Column } from '../components/ui/DataTable';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { ResultPanel } from '../features/ingest/ResultPanel';
import { UploadPanel } from '../features/ingest/UploadPanel';
import { WhereTheyAre } from '../features/ingest/WhereTheyAre';
import { useUploadHistory, type UploadRecord } from '../features/ingest/upload-history';
import { useDocumentTitle } from '../lib/document-title';
import { useFormat } from '../lib/format';
import { ownTimeZone } from '../lib/time-zone';

/** Of the ones that this browser remembers. */
const SHOWN = 10;

/**
 * Ingest, direction D (S50): the upload with its result under it, where the files are and the curl
 * example at its side, and this browser's last uploads.
 */
export default function IngestPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.ingest.title'));
  return (
    <section>
      <PageHeader title={t('pages.ingest.title')} description={t('pages.ingest.description')} />
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-4">
          <UploadPanel />
          <ResultPanel />
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <WhereTheyAre />
          <CurlCard />
        </div>
        <HistoryCard />
      </div>
    </section>
  );
}

function CurlCard() {
  const { t } = useTranslation();
  const origin = window.location.origin;
  const command = [
    `curl -X POST "${origin}/api/ingest?source=linux_auth&tz=${ownTimeZone()}" \\`,
    '  -H "Authorization: Bearer $INGEST_TOKEN" \\',
    '  -H "Content-Type: text/plain" \\',
    '  --data-binary @/var/log/auth.log',
  ].join('\n');

  // Not a labelled region: the example itself carries the panel's title as its name.
  return (
    <section className="flex min-w-0 flex-col gap-3 rounded-panel border border-line bg-raised px-4 py-4">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <h2 className="text-lead font-bold text-fg">{t('ingest.curl.title')}</h2>
        {/* Taller than the title: the margin keeps it from pushing the title down. */}
        <CopyTextButton
          size="sm"
          value={command}
          label={t('ingest.curl.copy')}
          what="curl"
          className="-my-1.5"
        />
      </div>
      <p className="text-small text-muted">{t('ingest.curl.description')}</p>
      <CodeBlock text={command} label={t('ingest.curl.title')} className="bg-code! text-caption!" />
      <p className="text-small text-muted">{t('ingest.curl.ndjson')}</p>
    </section>
  );
}

/** This browser's last uploads: a table, or cards on a phone. */
function HistoryCard() {
  const { t } = useTranslation();
  const history = useUploadHistory().slice(0, SHOWN);
  const format = useFormat();
  const columns: Array<Column<UploadRecord>> = [
    {
      id: 'when',
      header: t('ingest.history.when'),
      cell: (record) => (
        <time dateTime={record.at} className="whitespace-nowrap text-muted">
          {format.dateTime(record.at)}
        </time>
      ),
    },
    {
      id: 'file',
      header: t('ingest.history.file'),
      cell: (record) => (
        <span className="block max-w-[14rem] truncate font-mono text-small">{record.fileName}</span>
      ),
    },
    {
      id: 'source',
      header: t('ingest.upload.source'),
      cell: (record) => t(`sources.${record.source}`),
      className: 'hidden @2xl:table-cell',
    },
    {
      id: 'host',
      header: t('ingest.upload.host'),
      cell: (record) => <HostOf record={record} />,
      className: 'hidden @xl:table-cell',
    },
    {
      id: 'accepted',
      header: t('ingest.history.accepted'),
      cell: ({ summary: { accepted, repeated } }) => (
        <>
          <span className="font-mono text-small">{format.number(accepted)}</span>
          {repeated > 0 ? (
            <span className="block text-caption text-muted">
              {t('ingest.history.repeated', { value: format.number(repeated) })}
            </span>
          ) : null}
        </>
      ),
      className: 'text-right',
    },
    {
      id: 'rejected',
      header: t('ingest.history.rejected'),
      cell: (record) => (
        <span className="font-mono text-small">{format.number(record.summary.rejected)}</span>
      ),
      className: 'text-right',
    },
  ];
  return (
    // On a phone the uploads are cards, so the panel steps back to a titled list.
    <Panel
      title={t('ingest.history.title')}
      className="max-sm:border-0 max-sm:bg-transparent max-sm:p-0 xl:col-span-2"
    >
      {history.length === 0 ? (
        <p className="text-muted">{t('ingest.history.empty')}</p>
      ) : (
        <div className="sm:-mx-4 sm:-mb-4 [&_th]:bg-raised [&_tr:last-child>td]:border-b-0">
          <DataTable
            caption={t('ingest.history.title')}
            columns={columns}
            rows={history}
            getRowId={(record) => `${record.at}-${record.fileName}`}
            rowLabel={(record) => record.fileName}
            renderCard={(record) => <HistoryRow record={record} />}
          />
        </div>
      )}
    </Panel>
  );
}

/** The machine that was written for a file, or that its lines say theirs. */
function HostOf({ record }: { record: UploadRecord }) {
  const { t } = useTranslation();
  return record.host === '' ? (
    <span className="text-small text-muted">{t('ingest.history.eachLine')}</span>
  ) : (
    <span className="font-mono text-small">{record.host}</span>
  );
}

function HistoryRow({ record }: { record: UploadRecord }): ReactNode {
  const { t } = useTranslation();
  const format = useFormat();
  const { accepted, repeated, rejected } = record.summary;
  return (
    <span className="flex flex-col gap-1">
      <span className="font-mono font-bold break-all text-fg">{record.fileName}</span>
      <span className="text-small text-muted">
        {t(repeated > 0 ? 'ingest.history.countsOf' : 'ingest.history.counts', {
          accepted: format.number(accepted),
          repeated: format.number(repeated),
          rejected: format.number(rejected),
        })}
      </span>
      <span className="text-small text-muted">
        {t(`sources.${record.source}`)}, <HostOf record={record} />
      </span>
      <time dateTime={record.at} className="text-small text-muted">
        {format.dateTime(record.at)}
      </time>
    </span>
  );
}
