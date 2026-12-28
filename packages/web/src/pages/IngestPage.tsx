import {
  SOURCE_TYPES,
  WEB_LOG_SOURCES,
  uploadQuerySchema,
  type SourceType,
} from '@centinela/shared';
import { FileText, Upload } from 'lucide-react';
import { useId, useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useUploadLog } from '../api/hooks';
import { Button } from '../components/ui/Button';
import { CopyTextButton } from '../components/ui/CopyButton';
import { CodeBlock } from '../components/ui/CodeBlock';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Panel } from '../components/ui/Panel';
import { SelectField, TextField, labelClass } from '../components/ui/Fields';
import { PageHeader } from '../components/ui/PageHeader';
import { ErrorState } from '../components/ui/States';
import {
  addUploadRecord,
  readUploadHistory,
  type UploadRecord,
} from '../features/ingest/upload-history';
import { useFormat } from '../lib/format';
import { useRefusal } from '../lib/refusal';
import { useSingleFlight } from '../lib/single-flight';
import { useDocumentTitle } from '../lib/document-title';
import { ownTimeZone } from '../lib/time-zone';

/** Same limit as the server (ARCHITECTURE §9, §12): checked before reading the file. */
export const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;

/**
 * The logs whose lines do not say which machine they are of, so whoever uploads one has to. In
 * the others the line says it, and what is written here is for the ones that do not (S71).
 */
const NAMELESS: ReadonlySet<SourceType> = new Set([...WEB_LOG_SOURCES, 'm365_audit']);

/**
 * Ingest, direction D (S50): the upload and the curl example side by side, the result of
 * the last upload under them, and this browser's last uploads.
 */
export default function IngestPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.ingest.title'));
  const [history, setHistory] = useState<UploadRecord[]>(readUploadHistory);
  const [last, setLast] = useState<UploadRecord | null>(null);
  return (
    <section>
      <PageHeader title={t('pages.ingest.title')} description={t('pages.ingest.description')} />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <UploadCard
          onStart={() => setLast(null)}
          onUploaded={(record) => {
            setLast(record);
            setHistory((current) => addUploadRecord(current, record));
          }}
        />
        <CurlCard />
        {last ? <SummaryView record={last} /> : null}
        <HistoryCard history={history} />
      </div>
    </section>
  );
}

function UploadCard({
  onStart,
  onUploaded,
}: {
  onStart: () => void;
  onUploaded: (record: UploadRecord) => void;
}) {
  const { t } = useTranslation();
  const upload = useUploadLog();
  // Busy from the first click: reading the file comes before the request starts.
  const flight = useSingleFlight();
  const fileInputId = useId();
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState<SourceType>('linux_auth');
  const [host, setHost] = useState('');
  const [tz, setTz] = useState(ownTimeZone);
  const [formError, setFormError] = useState<string | null>(null);
  const nameless = NAMELESS.has(source);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (flight.busy) return;
    setFormError(null);
    onStart();
    if (!file) {
      setFormError(t('ingest.errors.noFile'));
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      setFormError(t('ingest.errors.tooLarge'));
      return;
    }
    const named = host.trim();
    if (named === '' && nameless) {
      setFormError(t('ingest.errors.hostMissing'));
      return;
    }
    const query = uploadQuerySchema.safeParse({ source, tz, ...(named && { host: named }) });
    if (!query.success) {
      const field = String(query.error.issues[0]?.path[0] ?? '');
      setFormError(field === 'tz' ? t('ingest.errors.tz') : t('ingest.errors.host'));
      return;
    }
    const params = query.data;
    flight.run(async () => {
      let text: string;
      try {
        text = await file.text();
      } catch {
        setFormError(t('ingest.errors.read'));
        return;
      }
      await upload.mutateAsync(
        { query: params, text },
        {
          onSuccess: (summary) => {
            onUploaded({
              at: new Date().toISOString(),
              fileName: file.name.slice(0, 255),
              source: params.source,
              host: named,
              summary,
            });
          },
        },
      );
    });
  }

  return (
    <Panel title={t('ingest.upload.title')}>
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
        <p className="-mt-1 text-small text-muted">{t('ingest.upload.description')}</p>
        <div className="flex flex-col gap-1.5">
          <span className={labelClass} aria-hidden="true">
            {t('ingest.upload.file')}
          </span>
          {/* A drawn file picker: the native one speaks the browser's language, not the app's. */}
          <div className="flex flex-wrap items-center gap-3">
            <input
              id={fileInputId}
              type="file"
              accept=".log,.txt,.json,.ndjson,text/plain"
              aria-label={t('ingest.upload.file')}
              aria-describedby={`${fileInputId}-hint`}
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
              disabled={flight.busy}
              className="peer sr-only"
            />
            <label
              htmlFor={fileInputId}
              className="inline-flex h-10 cursor-pointer items-center gap-2 rounded-control border border-line-strong px-3.5 font-semibold text-fg transition-colors duration-100 peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-focus peer-disabled:cursor-not-allowed peer-disabled:border-transparent peer-disabled:bg-disabled peer-disabled:text-disabled-fg hover:border-line-hover hover:bg-hover active:translate-y-px active:bg-pressed"
            >
              <FileText aria-hidden="true" strokeWidth={1.75} className="size-4" />
              {t('ingest.upload.choose')}
            </label>
            <span className="min-w-0 truncate text-muted">
              {file ? file.name : t('ingest.upload.noFile')}
            </span>
          </div>
          <p id={`${fileInputId}-hint`} className="text-small text-muted">
            {t('ingest.upload.limit')}
          </p>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {/* The whole width: cut short, four of the logs of web servers read the same. */}
          <SelectField
            className="sm:col-span-2"
            label={t('ingest.upload.source')}
            value={source}
            onChange={(event) => {
              const next =
                SOURCE_TYPES.find((value) => value === event.target.value) ?? 'linux_auth';
              setSource(next);
            }}
            options={SOURCE_TYPES.map((value) => ({ value, label: t(`sources.${value}`) }))}
          />
          <TextField
            label={t('ingest.upload.host')}
            value={host}
            onChange={(event) => setHost(event.target.value)}
            maxLength={255}
            spellCheck={false}
            required={nameless}
            hint={t(nameless ? 'ingest.upload.hostNeeded' : 'ingest.upload.hostHint')}
          />
          <TextField
            label={t('ingest.upload.tz')}
            value={tz}
            onChange={(event) => setTz(event.target.value)}
            maxLength={64}
            spellCheck={false}
            hint={t('ingest.upload.tzHint')}
          />
        </div>
        <div>
          <Button type="submit" variant="primary" icon={Upload} loading={flight.busy}>
            {flight.busy ? t('ingest.upload.sending') : t('ingest.upload.submit')}
          </Button>
        </div>
        {formError ? (
          <p role="alert" className="font-semibold text-danger">
            {formError}
          </p>
        ) : null}
        {upload.isError ? <ErrorState error={upload.error} /> : null}
      </form>
    </Panel>
  );
}

/** The last upload's counts, and why its first rejected lines were. */
function SummaryView({ record }: { record: UploadRecord }) {
  const { t } = useTranslation();
  const format = useFormat();
  const refusal = useRefusal();
  const { summary } = record;
  const headingId = useId();
  return (
    <section
      role="status"
      aria-labelledby={headingId}
      className="flex min-w-0 flex-col gap-3 rounded-panel border border-line bg-raised px-4 py-4 xl:col-span-2"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 id={headingId} className="text-lead font-bold text-fg">
          {t('ingest.result.title')}
        </h2>
        <span className="min-w-0 truncate font-mono text-small text-muted">{record.fileName}</span>
      </div>
      <ul className="flex flex-wrap gap-x-8 gap-y-1">
        <li>{t('ingest.result.accepted', { value: format.number(summary.accepted) })}</li>
        <li>{t('ingest.result.rejected', { value: format.number(summary.rejected) })}</li>
        <li>
          {t('ingest.result.alerts', {
            value: format.number(summary.alertsCreated + summary.alertsUpdated),
          })}
        </li>
        <li>{t('ingest.result.duration', { value: format.durationMs(summary.durationMs) })}</li>
      </ul>
      {summary.rejections.length > 0 ? (
        <div className="flex flex-col gap-1.5">
          <p className="text-small font-bold text-fg">{t('ingest.result.rejections')}</p>
          <ul className="rounded-control border border-line bg-code px-3 py-2 text-small break-words text-fg">
            {summary.rejections.map((rejection) => (
              <li key={rejection.line}>
                <strong className="font-bold">
                  {t('ingest.result.line', { line: format.number(rejection.line) })}
                </strong>{' '}
                {refusal(rejection.reason)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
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
function HistoryCard({ history }: { history: UploadRecord[] }) {
  const { t } = useTranslation();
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
      cell: (record) => (
        <span className="font-mono text-small">{format.number(record.summary.accepted)}</span>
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
  return (
    <span className="flex flex-col gap-1">
      <span className="font-mono font-bold break-all text-fg">{record.fileName}</span>
      <span className="text-small text-muted">
        {t('ingest.history.counts', {
          accepted: format.number(record.summary.accepted),
          rejected: format.number(record.summary.rejected),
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
