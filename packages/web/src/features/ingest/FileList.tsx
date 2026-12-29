/** The files that are going to be uploaded, or were: which log each one is, and how it goes (S72). */
import { SOURCE_TYPES, type SourceType } from '@centinela/shared';
import { clsx } from 'clsx';
import { X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { SelectField } from '../../components/ui/Fields';
import { StatusLine } from '../../components/ui/StatusLine';
import { useFormat } from '../../lib/format';
import type { UploadRecord } from './upload-history';
import type { Upload } from './uploads';
import { useUploads } from './uploads-context';

const percentOf = (read: number): number => Math.round(100 * read);

/** With more than these the list has its own scroll, or what uploads them would be far below. */
const MANY = 7;

/** `after` is the id of what comes after the list. */
export function FileList({ history, after }: { history: readonly UploadRecord[]; after: string }) {
  const { t } = useTranslation();
  const { files } = useUploads();
  if (files.length === 0) return null;
  const many = files.length > MANY;
  return (
    <div className="flex flex-col gap-2">
      {files.length > 1 ? <AllOfThem files={files} /> : null}
      {many ? (
        // Each file has two controls, and a hundred of them are two hundred presses of Tab.
        <a
          href={`#${after}`}
          className="sr-only focus:not-sr-only focus:self-start focus:rounded-control focus:bg-accent focus:px-3 focus:py-2 focus:font-semibold focus:text-accent-fg"
        >
          {t('ingest.files.skip')}
        </a>
      ) : null}
      <ul
        aria-label={t('ingest.files.title')}
        tabIndex={many ? 0 : undefined}
        className={clsx(
          'flex flex-col divide-y divide-line rounded-control border border-line',
          many && 'relative max-h-96 overflow-y-auto',
        )}
      >
        {files.map((upload) => (
          <FileRow
            key={upload.id}
            upload={upload}
            before={history.find(({ mark }) => mark !== undefined && mark === upload.mark)}
          />
        ))}
      </ul>
    </div>
  );
}

/** What is not to be seen in a list with a hundred of them. */
function AllOfThem({ files }: { files: readonly Upload[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  const count = files.length;
  const left = files.filter(({ state }) => ['reading', 'waiting', 'sending'].includes(state.kind));
  const unknown = files.filter(({ source, state }) => source === null && state.kind === 'ready');
  const size = format.bytes(files.reduce((total, { file }) => total + file.size, 0));
  return (
    <p className="text-small text-muted">
      {left.length > 0
        ? t('ingest.files.going', { done: count - left.length, count })
        : t('ingest.files.total', { count, size })}
      {left.length === 0 && unknown.length > 0 ? (
        <span className="text-warn">
          {' '}
          {t('ingest.files.unknownOnes', { count: unknown.length })}
        </span>
      ) : null}
    </p>
  );
}

function FileRow({ upload, before }: { upload: Upload; before: UploadRecord | undefined }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { phase, store } = useUploads();
  const { id, file, state } = upload;
  const { name } = file;
  return (
    <li className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 px-3 py-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
      <span className="flex min-w-0 items-baseline gap-2">
        <span title={name} className="min-w-0 truncate font-mono text-small text-fg">
          {name}
        </span>
        <span className="shrink-0 text-caption text-muted">{format.bytes(file.size)}</span>
      </span>
      <div className="min-w-0 max-sm:order-last max-sm:col-span-2">
        <HowItGoes upload={upload} />
      </div>
      {phase === 'idle' ? (
        <button
          type="button"
          aria-label={t('ingest.files.remove', { name })}
          onClick={() => store.remove(id)}
          className="grid size-7 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:bg-pressed"
        >
          <X aria-hidden="true" strokeWidth={1.75} className="size-4" />
        </button>
      ) : (
        <span className="size-7" />
      )}
      {state.kind === 'otherLog' ? (
        <p role="alert" className="col-span-full text-small text-danger">
          {t('ingest.files.otherLog')}
        </p>
      ) : state.kind === 'ready' && before !== undefined ? (
        <p className="col-span-full text-small text-muted">
          {t('ingest.files.before', { date: format.shortDateTime(before.at) })}
        </p>
      ) : null}
    </li>
  );
}

function HowItGoes({ upload }: { upload: Upload }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { phase, store } = useUploads();
  const { id, file, source, state, sent } = upload;
  const { name } = file;
  const { accepted, repeated } = sent.summary;
  const value = format.number(accepted);
  const taken =
    repeated > 0
      ? t('ingest.files.takenOf', { value, repeated: format.number(repeated) })
      : t('ingest.files.taken', { count: accepted, value });
  switch (state.kind) {
    case 'reading':
      return <StatusLine tone="pending">{t('ingest.files.reading')}</StatusLine>;
    case 'useless':
      return (
        <p className="text-small text-danger">
          {t(`ingest.files.useless.${state.why}`)} {sent.pieces > 0 ? taken : null}
        </p>
      );
    case 'ready':
    case 'otherLog':
      return (
        <SelectField
          label={t('ingest.files.sourceOf', { name })}
          hideLabel
          value={source ?? ''}
          disabled={phase !== 'idle'}
          onChange={({ target }) => {
            const chosen = SOURCE_TYPES.find((value) => value === target.value);
            if (chosen !== undefined) store.choose(id, chosen);
          }}
          options={[
            ...(source === null ? [{ value: '', label: t('ingest.files.unknown') }] : []),
            ...SOURCE_TYPES.map((value: SourceType) => ({ value, label: t(`sources.${value}`) })),
          ]}
        />
      );
    case 'waiting':
      return <p className="text-small text-muted">{t('ingest.files.waiting')}</p>;
    case 'sending':
      return <Progress name={name} read={sent.read} paused={state.paused} />;
    case 'halfway':
      return (
        <StatusLine tone="warn">
          {t('ingest.files.halfway', { percent: percentOf(sent.read) })}
        </StatusLine>
      );
    case 'done':
      return <StatusLine tone="ok">{taken}</StatusLine>;
  }
}

function Progress({ name, read, paused }: { name: string; read: number; paused: boolean }) {
  const { t } = useTranslation();
  const percent = percentOf(read);
  const says = t(paused ? 'ingest.files.paused' : 'ingest.files.percent', { percent });
  return (
    <div className="flex items-center gap-3">
      <div
        role="progressbar"
        aria-label={name}
        aria-valuenow={percent}
        aria-valuetext={says}
        className="h-1.5 min-w-16 flex-1 overflow-hidden rounded-full bg-line"
      >
        <div className="h-full bg-accent" style={{ width: `${percent}%` }} />
      </div>
      <span aria-hidden="true" className="shrink-0 text-small text-muted tabular-nums">
        {says}
      </span>
    </div>
  );
}
