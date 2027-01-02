/**
 * The hosts (S14): each with its status, what it sends, when Centinela last heard from it,
 * how far behind its events arrive, its events of the last 24 hours, the lines refused
 * and how long it may stay quiet. Columns hide by the room the table has, the name and the
 * status last; a row opens a drawer that shows every value, hidden or not, and what it sent that
 * nobody could read (S59), and where an administrator changes the limit or the note, or says that
 * it is not going to send any more (S67). Notes are typed by analysts and host names come from the
 * network: both render as text.
 */
import {
  FLUENT_BIT_FILE,
  FLUENT_BIT_SERVICE,
  MAX_HOST_NOTE_LENGTH,
  type HostStatus,
  type HostSummary,
  type StillAllowed,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { ListChecks, Pencil, Trash2 } from 'lucide-react';
import { usePhone } from '../../lib/media';
import { useId, useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { None } from '../../components/ui/None';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { SelectField, TextArea } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { Truncate } from '../../components/ui/Truncate';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { LookOnly } from '../auth/access';
import { useCan } from '../auth/hooks';
import { DeviceSection } from './DeviceSection';
import { LIMIT_OPTIONS, isOffered, limitValue } from './form';
import { useDevices, useRemoveHost, useUpdateHost } from './hooks';
import { LeftToDo, RetireSection } from './Retire';
import { UnreadLines } from './UnreadLines';

const DAY_MS = 24 * 60 * 60 * 1000;
/** The count of refused lines is of ever: what stands out is a host that has some of today. */
const isOfToday = (at: string | null, now = Date.now()) =>
  at !== null && now - Date.parse(at) < DAY_MS;

/**
 * A host's state as direction D draws it: a dot and the state's name, never the colour
 * alone. Sending is a teal dot, silent a red one with red text, waiting a hollow ring, and one
 * that was retired a grey dot.
 */
export function HostStatusLine({ status }: { status: HostStatus }) {
  const { t } = useTranslation();
  return (
    <span
      data-status={status}
      className={clsx(
        'inline-flex items-center gap-2 font-bold',
        status === 'silent' ? 'text-danger' : status === 'ok' ? 'text-fg' : 'text-muted',
      )}
    >
      <HostDot status={status} />
      {t(`hosts.status.${status}`)}
    </span>
  );
}

function HostDot({ status }: { status: HostStatus }) {
  return (
    <span
      aria-hidden="true"
      className={clsx(
        'size-[9px] shrink-0 rounded-full',
        status === 'ok' && 'bg-ok',
        status === 'silent' && 'bg-danger',
        status === 'waiting' && 'border-2 border-faint',
        status === 'retired' && 'bg-faint',
      )}
    />
  );
}

export function HostsTable({
  hosts,
  none,
  opened,
  onClosed,
  onAgain,
}: {
  hosts: HostSummary[] | undefined;
  /**
   * What there is instead of the table when no host is left. The panel of the last one stays: it
   * says what to take out of the machine, and it went away with the table (S92).
   */
  none?: ReactNode;
  /** The one that whoever came here wants to see (S59), and how to say that they closed it. */
  opened?: string | undefined;
  onClosed?: (() => void) | undefined;
  /** Shows once more how to install one that has not sent anything (S54). */
  onAgain?: ((name: string) => void) | undefined;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const phone = usePhone();
  const admin = useCan('admin');
  const [editing, setEditing] = useState<HostSummary | null>(
    () => hosts?.find(({ name }) => name === opened) ?? null,
  );
  const close = () => {
    setEditing(null);
    onClosed?.();
  };

  const limitText = (seconds: number | null) => {
    if (seconds === null) return t('hosts.noLimit');
    const value = limitValue(seconds);
    return isOffered(value) ? t(`hosts.limits.${value}`) : format.span(seconds * 1000);
  };
  const sourcesText = (host: HostSummary) =>
    host.sources.length === 0 ? (
      <span className="text-muted">{t('hosts.noSources')}</span>
    ) : (
      <>
        {host.sources.map((source) => t(`sources.${source}`)).join(', ')}
        <Missing host={host} />
      </>
    );
  const lastSignal = (host: HostSummary) =>
    host.lastSeenAt ? (
      <time dateTime={host.lastSeenAt} title={format.dateTime(host.lastSeenAt)}>
        {format.relative(host.lastSeenAt)}
      </time>
    ) : (
      <span className="text-muted">{t('hosts.never')}</span>
    );
  const lagText = (host: HostSummary) =>
    host.lagSeconds === null ? <None /> : format.span(Math.max(0, host.lagSeconds) * 1000);
  /** What the table shows about a host, for the drawer: narrow tables hide some of it. */
  const facts = (host: HostSummary) => [
    { term: t('hosts.columns.status'), value: <HostStatusLine status={host.status} /> },
    { term: t('hosts.columns.sources'), value: sourcesText(host) },
    { term: t('hosts.columns.lastSignal'), value: lastSignal(host) },
    { term: t('hosts.columns.lag'), value: lagText(host) },
    { term: t('hosts.columns.events'), value: format.number(host.eventsLast24h) },
    {
      term: t('hosts.columns.rejected'),
      value:
        host.lastRejectedAt === null
          ? format.number(host.linesRejected)
          : t('hosts.rejectedLast', {
              value: format.number(host.linesRejected),
              when: format.relative(host.lastRejectedAt),
            }),
    },
    ...(host.retiredAt === null || host.retiredBy === null
      ? []
      : [
          {
            term: t('hosts.retire.when'),
            value: t('hosts.retire.by', {
              when: format.dateTime(host.retiredAt),
              who: host.retiredBy,
            }),
          },
        ]),
    // An administrator has these two in the form.
    ...(admin && host.status !== 'retired'
      ? []
      : [
          { term: t('hosts.columns.limit'), value: limitText(host.silentAfterSeconds) },
          { term: t('hosts.columns.note'), value: host.note ?? <None feminine /> },
        ]),
  ];

  const rejectedText = (host: HostSummary) => (
    <span
      className={clsx(
        'font-mono text-small',
        isOfToday(host.lastRejectedAt) ? 'font-bold text-warn' : 'text-muted',
      )}
    >
      {format.number(host.linesRejected)}
    </span>
  );

  // Direction D's order: the state first, then the host, what it sends, its events and when
  // it was last heard from. Columns hide by the room the table has (its container, in rem
  // of 14 px): the widths were measured with the longer Spanish texts, so the last column,
  // the button, is never cut off. What a narrow table hides is in the drawer.
  const columns: Array<Column<HostSummary>> = [
    {
      id: 'status',
      header: t('hosts.columns.status'),
      cell: (host) => <HostStatusLine status={host.status} />,
      className: 'min-w-[7rem]',
    },
    {
      id: 'name',
      header: t('hosts.columns.name'),
      // Wide enough for a usual name on one line; a very long one wraps inside its cell.
      cell: (host) => (
        <span className="block max-w-[18rem] min-w-[8rem] font-mono text-small font-bold text-fg [overflow-wrap:anywhere]">
          {host.name}
        </span>
      ),
    },
    {
      id: 'sources',
      header: t('hosts.columns.sources'),
      cell: (host) => <span className="block min-w-[8rem]">{sourcesText(host)}</span>,
      className: 'hidden @4xl:table-cell',
    },
    {
      id: 'events',
      header: t('hosts.columns.events'),
      className: 'text-right whitespace-nowrap',
      cell: (host) => (
        <span className="font-mono text-small">{format.number(host.eventsLast24h)}</span>
      ),
    },
    {
      id: 'lastSignal',
      header: t('hosts.columns.lastSignal'),
      cell: (host) => (
        <span className={host.status === 'silent' ? 'font-bold text-danger' : 'text-muted'}>
          {lastSignal(host)}
        </span>
      ),
      className: 'whitespace-nowrap',
    },
    {
      id: 'rejected',
      header: t('hosts.columns.rejected'),
      className: 'hidden @[65rem]:table-cell text-right',
      cell: rejectedText,
    },
    {
      id: 'lag',
      header: t('hosts.columns.lag'),
      cell: (host) => lagText(host),
      className: 'hidden @[70rem]:table-cell whitespace-nowrap',
    },
    {
      id: 'limit',
      header: t('hosts.columns.limit'),
      cell: (host) => limitText(host.silentAfterSeconds),
      className: 'hidden @5xl:table-cell whitespace-nowrap',
    },
    {
      id: 'note',
      header: t('hosts.columns.note'),
      cell: (host) =>
        host.note ? <Truncate text={host.note} className="max-w-[16rem]" /> : <None feminine />,
      className: 'hidden @[88rem]:table-cell',
    },
  ];
  const actions: Column<HostSummary> = {
    id: 'actions',
    header: <span className="sr-only">{t('hosts.columns.actions')}</span>,
    cell: (host) =>
      host.status === 'waiting' && onAgain ? (
        <Button
          size="sm"
          variant="quiet"
          icon={ListChecks}
          aria-label={t('hosts.again.stepsOf', { host: host.name })}
          onClick={() => onAgain(host.name)}
        >
          {t('hosts.again.steps')}
        </Button>
      ) : host.status === 'retired' ? (
        <Button
          size="sm"
          variant="quiet"
          icon={ListChecks}
          aria-label={t('hosts.retire.stepsOf', { host: host.name })}
          onClick={() => setEditing(host)}
        >
          {t('hosts.again.steps')}
        </Button>
      ) : (
        <Button
          size="sm"
          variant="quiet"
          icon={Pencil}
          aria-label={t('hosts.changeHost', { host: host.name })}
          onClick={() => setEditing(host)}
        >
          {t('hosts.change')}
        </Button>
      ),
    className: 'w-px whitespace-nowrap',
  };
  const own = admin ? [...columns, actions] : columns;

  return (
    <div className="flex flex-col gap-2.5">
      {none ?? (
        <>
          {/* A raised panel on a desktop; the sticky headers take its fill. */}
          <div
            className={clsx(
              !phone && 'rounded-panel border border-line bg-raised pt-1 [&_th]:bg-raised',
              '[&_tr:last-child>td]:border-b-0',
            )}
          >
            {hosts === undefined ? (
              <TableSkeleton label={t('hosts.loading')} columns={own} rows={6} />
            ) : (
              <DataTable
                caption={t('hosts.table')}
                columns={own}
                rows={hosts}
                getRowId={(host) => host.name}
                rowLabel={(host) => `${host.name}, ${t(`hosts.status.${host.status}`)}`}
                onOpen={setEditing}
                renderCard={(host) => <HostCard host={host} lastSignal={lastSignal(host)} />}
              />
            )}
          </div>
          {/* The cards of a phone leave these two columns to the drawer, which explains them. */}
          {phone ? null : <ColumnHints />}
        </>
      )}
      {editing ? (
        <HostDrawer
          host={editing}
          facts={facts(editing)}
          admin={admin}
          onAgain={onAgain}
          onClose={close}
        />
      ) : null}
    </div>
  );
}

/** The logs that were chosen for a host that sends, and of which nothing has ever come (S68). */
const missingOf = (host: HostSummary) =>
  host.status === 'ok' || host.status === 'silent' ? host.awaited : [];

function Missing({ host }: { host: HostSummary }) {
  const { t } = useTranslation();
  const missing = missingOf(host);
  return missing.length === 0 ? null : (
    <span className="block font-bold text-warn">
      {t('hosts.awaited.missing', {
        logs: missing.map((source) => t(`sources.${source}`)).join(', '),
      })}
    </span>
  );
}

/** What there is to do about them, in the panel of the host. */
function Awaited({ host }: { host: HostSummary }) {
  const { t } = useTranslation();
  const missing = missingOf(host);
  if (missing.length === 0) return null;
  const title = t('hosts.awaited.title', {
    logs: missing.map((source) => t(`sources.${source}`)).join(', '),
  });
  return (
    <section
      aria-label={title}
      className="mb-5 flex flex-col gap-2 border-b border-line pb-5 text-small"
    >
      <p className="font-bold text-fg">{title}</p>
      <p className="text-muted">{t('hosts.awaited.text', { file: FLUENT_BIT_FILE.linux })}</p>
      <CodeBlock
        text={`sudoedit ${FLUENT_BIT_FILE.linux}\nsudo systemctl restart ${FLUENT_BIT_SERVICE}`}
        className="bg-code! text-caption!"
      />
    </section>
  );
}

/** What the lag and the rejected lines count, in one paragraph. */
function ColumnHints() {
  const { t } = useTranslation();
  return (
    <p className="max-w-prose text-small text-muted">
      {t('hosts.lagHint')} {t('hosts.rejectedHint')}
    </p>
  );
}

/**
 * A host on a phone: its dot and name, its state and when it was last heard from, what it
 * sends and its events of the last 24 hours. Phrasing content only: the card is a button.
 */
function HostCard({ host, lastSignal }: { host: HostSummary; lastSignal: ReactNode }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <span className="flex flex-col gap-2">
      {/* A long name takes the line and the state goes under it, not beside its pieces. */}
      <span className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <span className="flex max-w-full min-w-0 items-center gap-2.5">
          <HostDot status={host.status} />
          <span className="min-w-0 font-mono font-bold text-fg [overflow-wrap:anywhere]">
            {host.name}
          </span>
        </span>
        <span
          className={clsx(
            'shrink-0',
            host.status === 'silent' ? 'font-bold text-danger' : 'text-muted',
          )}
        >
          {t(`hosts.status.${host.status}`)}
          {host.lastSeenAt ? <>, {lastSignal}</> : null}
        </span>
      </span>
      <span className="flex items-baseline justify-between gap-3 text-small">
        <span className="min-w-0 text-muted">
          {host.sources.length === 0
            ? t('hosts.noSources')
            : host.sources.map((source) => t(`sources.${source}`)).join(', ')}
          <Missing host={host} />
        </span>
        <span className="shrink-0 text-fg">
          {t('hosts.eventsInDay', { value: format.number(host.eventsLast24h) })}
        </span>
      </span>
    </span>
  );
}

/**
 * What there is to do with a host that was added and has not sent anything (S54). One that was
 * retired and is waited for again has (S67), so it is not taken out as if it had never been.
 */
function NotYet({
  host,
  onAgain,
  onClose,
}: {
  host: HostSummary;
  onAgain: (name: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const remove = useRemoveHost();
  const flight = useSingleFlight();
  return (
    <section
      aria-label={t('hosts.again.notYet')}
      className="mb-5 flex flex-col gap-3 border-b border-line pb-5"
    >
      <p className="text-fg">
        {t(host.lastSeenAt === null ? 'hosts.again.hint' : 'hosts.retire.waiting')}
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          icon={ListChecks}
          onClick={() => {
            onClose();
            onAgain(host.name);
          }}
        >
          {t('hosts.again.steps')}
        </Button>
        {host.lastSeenAt === null ? (
          <Button
            variant="danger"
            icon={Trash2}
            loading={flight.busy}
            onClick={() =>
              flight.run(async () => {
                await remove.mutateAsync(host.name);
                push({ title: t('hosts.again.removed', { host: host.name }) });
                onClose();
              })
            }
          >
            {t('hosts.again.remove')}
          </Button>
        ) : null}
      </div>
      {remove.isError ? <ErrorState error={remove.error} /> : null}
    </section>
  );
}

/** Everything about a host, and where an administrator changes what is of a person. */
function HostDrawer({
  host,
  facts,
  admin,
  onAgain,
  onClose,
}: {
  host: HostSummary;
  facts: ReadonlyArray<{ term: string; value: ReactNode }>;
  admin: boolean;
  onAgain: ((name: string) => void) | undefined;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const device = useDevices().data?.items.find(({ name }) => name === host.name);
  /** It has just been retired: what could still send in its name. */
  const [left, setLeft] = useState<readonly StillAllowed[]>();
  if (left !== undefined) {
    return (
      <Drawer narrow eyebrow={t('hosts.title')} title={host.name} onClose={onClose}>
        <LeftToDo justNow host={host.name} sources={host.sources} stillAllowed={left} />
        <DrawerFooter>
          <div className="flex justify-end">
            <Button onClick={onClose}>{t('hosts.ready.done')}</Button>
          </div>
        </DrawerFooter>
      </Drawer>
    );
  }
  const retired = host.status === 'retired';
  const back = host.retiredAt !== null && !retired;
  return (
    <Drawer
      narrow
      eyebrow={t('hosts.title')}
      title={admin && !retired ? t('hosts.changeHost', { host: host.name }) : host.name}
      onClose={onClose}
    >
      <div className="mb-5 flex flex-col gap-3 border-b border-line pb-5">
        <DescriptionList items={facts} />
        {back ? <p className="text-small text-warn">{t('hosts.retire.back')}</p> : null}
        <ColumnHints />
      </div>
      <Awaited host={host} />
      {host.linesRejected > 0 ? <UnreadLines host={host.name} /> : null}
      {device ? (
        <DeviceSection
          device={device}
          host={host}
          admin={admin}
          onSteps={() => {
            onClose();
            onAgain?.(host.name);
          }}
          onRemoved={onClose}
          onRetired={setLeft}
        />
      ) : host.status === 'waiting' && onAgain ? (
        <NotYet host={host} onAgain={onAgain} onClose={onClose} />
      ) : null}
      {!admin ? (
        <LookOnly role="admin" />
      ) : retired ? (
        <LeftToDo
          host={host.name}
          sources={host.sources}
          onAgain={
            onAgain &&
            (() => {
              onClose();
              onAgain(host.name);
            })
          }
        />
      ) : (
        <HostForm host={host} onDone={onClose}>
          {/* A device has its own way, and one that never sent anything is taken out. */}
          {device !== undefined || host.lastSeenAt === null ? null : (
            <RetireSection host={host} onRetired={setLeft} />
          )}
        </HostForm>
      )}
    </Drawer>
  );
}

function HostForm({
  host,
  onDone,
  children,
}: {
  host: HostSummary;
  onDone: () => void;
  /** What goes after its fields. */
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const update = useUpdateHost();
  const flight = useSingleFlight();
  const current = limitValue(host.silentAfterSeconds);
  const [limit, setLimit] = useState(current);
  const [note, setNote] = useState(host.note ?? '');
  const limitHintId = useId();

  const options = [
    ...LIMIT_OPTIONS.map((value) => ({ value, label: t(`hosts.limits.${value}`) })),
    // A limit set through the API that the list does not offer stays selectable.
    ...(isOffered(current) || host.silentAfterSeconds === null
      ? []
      : [
          {
            value: current,
            label: t('hosts.other', { span: format.span(host.silentAfterSeconds * 1000) }),
          },
        ]),
  ];

  function submit(event: FormEvent) {
    event.preventDefault();
    const trimmed = note.trim();
    flight.run(() =>
      update.mutateAsync(
        {
          name: host.name,
          body: {
            silentAfterSeconds: limit === 'none' ? null : Number(limit),
            note: trimmed === '' ? null : trimmed,
          },
        },
        { onSuccess: onDone },
      ),
    );
  }

  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-5" noValidate>
      <div className="flex flex-col gap-1.5">
        <SelectField
          label={t('hosts.limitLabel')}
          value={limit}
          onChange={(event) => setLimit(event.target.value)}
          options={options}
          aria-describedby={limitHintId}
        />
        <p id={limitHintId} className="text-small text-muted">
          {t('hosts.limitHint')}
        </p>
      </div>
      <TextArea
        label={t('hosts.noteLabel')}
        value={note}
        onChange={(event) => setNote(event.target.value)}
        maxLength={MAX_HOST_NOTE_LENGTH}
        rows={4}
      />
      {update.isError ? <ErrorState error={update.error} /> : null}
      {children}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Button onClick={onDone}>{t('hosts.cancel')}</Button>
          <Button type="submit" variant="primary" loading={flight.busy}>
            {flight.busy ? t('hosts.saving') : t('hosts.save')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}
