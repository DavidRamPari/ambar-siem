/** Somebody's own logs, taken from a machine as files (S72). */
import { WEB_LOG_SOURCES, uploadQuerySchema, type SourceType } from '@centinela/shared';
import { clsx } from 'clsx';
import { Files, Upload as UploadIcon } from 'lucide-react';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { useRefreshEvents } from '../../api/hooks';
import { Button } from '../../components/ui/Button';
import { TextField } from '../../components/ui/Fields';
import { Panel } from '../../components/ui/Panel';
import { ErrorState } from '../../components/ui/States';
import { FileList } from './FileList';
import { keepUpload, useUploadHistory } from './upload-history';
import { isReady, type Upload } from './uploads';
import { useUploads } from './uploads-context';
import { useFileDrop } from './use-file-drop';

/**
 * The logs whose lines do not say which machine they are of, so whoever uploads one has to. In
 * the others the line says it, and what is written here is for the ones that do not (S71).
 */
const NAMELESS: ReadonlySet<SourceType> = new Set([...WEB_LOG_SOURCES, 'm365_audit']);

const saidSchema = uploadQuerySchema.omit({ source: true });

/** What comes after the list of files, for whoever goes past it with the keyboard. */
const AFTER_FILES = 'after-files';

export function UploadPanel() {
  const { t } = useTranslation();
  const { files, phase, error, host, tz, store } = useUploads();
  const history = useUploadHistory();
  const refresh = useRefreshEvents();
  const [formError, setFormError] = useState<string | null>(null);
  const ready = files.filter(isReady);
  const unnamed = ready.flatMap(({ source }) =>
    source !== null && NAMELESS.has(source) ? [source] : [],
  );
  const nameless = unnamed.length > 0;
  // What happens in it is not of any machine.
  const tenant = nameless && unnamed.every((source) => source === 'm365_audit');
  const idle = phase === 'idle';

  const add = (chosen: readonly File[]) => {
    setFormError(null);
    store.add(chosen);
  };
  const over = useFileDrop(add, idle);

  /** Also when whoever uploads is on another page by then. */
  const onEnd = ({ file, mark, sent, begun }: Upload) => {
    if (begun === null) return;
    keepUpload({
      at: begun.at,
      fileName: file.name.slice(0, 255),
      source: begun.query.source,
      host: NAMELESS.has(begun.query.source) ? begun.query.host : '',
      summary: sent.summary,
      mark,
    });
    refresh();
  };

  function submit(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    if (ready.length === 0) {
      setFormError(t(files.length === 0 ? 'ingest.errors.noFile' : 'ingest.errors.noSource'));
      return;
    }
    const named = host.trim();
    if (named === '' && nameless) {
      setFormError(t(tenant ? 'ingest.upload.hostTenant' : 'ingest.errors.hostMissing'));
      return;
    }
    const said = saidSchema.safeParse({ tz, ...(named && { host: named }) });
    if (!said.success) {
      const field = said.error.issues[0]?.path[0];
      setFormError(t(field === 'tz' ? 'ingest.errors.tz' : 'ingest.errors.host'));
      return;
    }
    store.send(said.data, onEnd);
  }

  return (
    <Panel title={t('ingest.upload.title')}>
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
        <p className="-mt-1 text-small text-muted">{t('ingest.upload.description')}</p>
        <Chooser over={over} disabled={!idle} onChoose={add} />
        <FileList history={history} after={AFTER_FILES} />
        <div id={AFTER_FILES} tabIndex={-1} className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <TextField
            label={t('ingest.upload.host')}
            value={host}
            onChange={(event) => store.write({ host: event.target.value })}
            maxLength={255}
            spellCheck={false}
            disabled={!idle}
            required={nameless}
            hint={t(
              tenant
                ? 'ingest.upload.hostTenant'
                : nameless
                  ? 'ingest.upload.hostNeeded'
                  : 'ingest.upload.hostHint',
            )}
          />
          <TextField
            label={t('ingest.upload.tz')}
            value={tz}
            onChange={(event) => store.write({ tz: event.target.value })}
            maxLength={64}
            spellCheck={false}
            disabled={!idle}
            hint={t('ingest.upload.tzHint')}
          />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="submit"
            variant="primary"
            icon={UploadIcon}
            loading={!idle || files.some(({ state }) => state.kind === 'reading')}
          >
            {idle ? labelOf(ready) : t('ingest.upload.sending')}
          </Button>
          {idle ? null : (
            <Button onClick={store.stop} loading={phase === 'stopping'}>
              {t('ingest.upload.stop')}
            </Button>
          )}
        </div>
        {idle ? null : <p className="text-small text-muted">{t('ingest.upload.meanwhile')}</p>}
        {formError ? (
          <p role="alert" className="font-semibold text-danger">
            {formError}
          </p>
        ) : null}
        {error === undefined ? null : <ErrorState error={error} />}
      </form>
    </Panel>
  );

  function labelOf(turns: readonly Upload[]): string {
    if (turns.length === 0) return t('ingest.upload.submit');
    return t(
      turns.some(({ sent }) => sent.pieces > 0) ? 'ingest.upload.goOn' : 'ingest.upload.submitMany',
      { count: turns.length },
    );
  }
}

/** A drawn file picker: the native one speaks the browser's language, not the app's. */
function Chooser({
  over,
  disabled,
  onChoose,
}: {
  over: boolean;
  disabled: boolean;
  onChoose: (files: readonly File[]) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div
      className={clsx(
        'flex flex-col gap-2 rounded-control border border-dashed px-4 py-4 transition-colors duration-100',
        over ? 'border-accent-edge bg-selected' : 'border-line-strong',
      )}
    >
      <div className="flex flex-wrap items-center gap-3">
        <input
          id={id}
          type="file"
          multiple
          aria-label={t('ingest.upload.file')}
          aria-describedby={`${id}-hint`}
          onChange={({ target }) => {
            onChoose([...(target.files ?? [])]);
            // So that one that was taken out can be chosen again.
            target.value = '';
          }}
          disabled={disabled}
          className="peer sr-only"
        />
        <label
          htmlFor={id}
          className="inline-flex h-10 cursor-pointer items-center gap-2 rounded-control border border-line-strong px-3.5 font-semibold text-fg transition-colors duration-100 peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-focus peer-disabled:cursor-not-allowed peer-disabled:border-transparent peer-disabled:bg-disabled peer-disabled:text-disabled-fg hover:border-line-hover hover:bg-hover active:translate-y-px active:bg-pressed"
        >
          <Files aria-hidden="true" strokeWidth={1.75} className="size-4" />
          {t('ingest.upload.choose')}
        </label>
        <span className="text-muted max-sm:hidden">{t('ingest.upload.orDrop')}</span>
      </div>
      <p id={`${id}-hint`} className="text-small text-muted">
        {t('ingest.upload.limit')}
      </p>
    </div>
  );
}
