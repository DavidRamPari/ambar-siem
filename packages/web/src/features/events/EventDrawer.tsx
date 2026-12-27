import { clsx } from 'clsx';
import {
  MAX_MESSAGE_LENGTH,
  PARENT_COMMAND_LINE_LOGGED,
  type NormalizedEvent,
  type SearchEditor,
} from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useEvent } from '../../api/hooks';
import { Fragment, type ReactNode } from 'react';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyButton } from '../../components/ui/CopyButton';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { None } from '../../components/ui/None';
import { Drawer } from '../../components/ui/Drawer';
import { LoadingRegion, Skeleton, SkeletonText } from '../../components/ui/Skeleton';
import { lineWidth } from '../../components/ui/skeleton-widths';
import { ErrorState } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { hideAgain } from '../../lib/hidden-characters';
import { OutcomeLabel } from './OutcomeLabel';
import { displayUser } from '../alerts/entities';
import { Can } from '../auth/access';
import { wholeGist } from './gist';
import { ValueButtons } from './ValueButtons';

/** The search on the page, which the values of the event can narrow. */
interface Narrow {
  editor: SearchEditor;
  onSearch: (q: string) => void;
}

/**
 * Event detail: what it says in one line, whole; its normalized fields, the raw message and the
 * rule-matching field view. Each value can be copied and, where there is a search, kept in it or
 * left out. Over an alert there is none, and it links to where there is (S54).
 */
export function EventDrawer({
  id,
  narrow,
  onClose,
}: {
  id: string;
  narrow?: Narrow;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const event = useEvent(id);
  return (
    <Drawer title={t('events.drawer.title')} onClose={onClose}>
      {event.data !== undefined ? (
        <EventDetail event={event.data} narrow={narrow} />
      ) : event.isError ? (
        <ErrorState error={event.error} onRetry={() => event.refetch()} />
      ) : (
        <EventSkeleton />
      )}
    </Drawer>
  );
}

function EventDetail({ event, narrow }: { event: NormalizedEvent; narrow: Narrow | undefined }) {
  const { t } = useTranslation();
  const buttons = (field: string, value: string | number | undefined) =>
    value === undefined || narrow === undefined ? null : (
      <ValueButtons field={field} value={value} {...narrow} />
    );
  const format = useFormat();
  const fields = Object.entries(event.fields).sort(([a], [b]) => a.localeCompare(b));
  const parentLogged = event.fields[PARENT_COMMAND_LINE_LOGGED];
  const { 'destination.ip': address, 'destination.port': port } = event.fields;
  const to = typeof address === 'string' ? address : undefined;
  const toPort = typeof port === 'number' ? port : undefined;
  const says = wholeGist(event);
  const alreadySaid = says === event.message.trim();
  const { length } = hideAgain(event.message);
  const lineCut =
    length < MAX_MESSAGE_LENGTH
      ? null
      : t('events.drawer.lineCut', { value: format.number(MAX_MESSAGE_LENGTH) });
  return (
    <div className="flex flex-col gap-7">
      <section>
        <h3 className={SECTION_TITLE}>
          {t(alreadySaid ? 'events.drawer.raw' : 'events.drawer.says')}
        </h3>
        <CodeBlock
          text={says}
          label={t(alreadySaid ? 'events.drawer.raw' : 'events.drawer.says')}
          className="bg-code"
        />
        {alreadySaid && lineCut !== null ? (
          <p className="mt-1.5 text-small text-muted">{lineCut}</p>
        ) : null}
        {narrow === undefined ? (
          <p className="mt-2 text-small">
            <Link
              to={`/events?event=${event.id}`}
              className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
            >
              {t('events.drawer.inEvents')}
            </Link>
          </p>
        ) : null}
      </section>
      <section>
        <h3 className={SECTION_TITLE}>{t('events.drawer.normalized')}</h3>
        <DescriptionList
          items={[
            {
              term: t('events.table.time'),
              value: <time dateTime={event.ts}>{format.dateTime(event.ts)}</time>,
            },
            {
              term: t('events.drawer.ingestedAt'),
              value: <time dateTime={event.ingestedAt}>{format.dateTime(event.ingestedAt)}</time>,
            },
            {
              term: t('events.table.source'),
              value: (
                <WithButtons buttons={buttons('source', event.source)}>
                  {t(`sources.${event.source}`)}
                </WithButtons>
              ),
            },
            {
              term: t('events.table.host'),
              value: <Copyable value={event.host} buttons={buttons('host', event.host)} />,
            },
            {
              term: t('events.drawer.category'),
              value: (
                <WithButtons buttons={buttons('category', event.category)}>
                  {t(`categories.${event.category}`)}
                </WithButtons>
              ),
            },
            {
              term: t('events.table.action'),
              value: (
                <WithButtons buttons={buttons('action', event.action)}>
                  <span className="font-mono">{event.action}</span>
                </WithButtons>
              ),
            },
            {
              term: t('events.table.outcome'),
              value: (
                <WithButtons buttons={buttons('outcome', event.outcome)}>
                  <OutcomeLabel outcome={event.outcome} />
                </WithButtons>
              ),
            },
            {
              term: t('events.table.user'),
              value: <Copyable value={displayUser(event)} buttons={buttons('user', event.user)} />,
            },
            {
              term: t('events.table.srcIp'),
              value: <Copyable value={event.srcIp} feminine buttons={buttons('ip', event.srcIp)} />,
            },
            {
              term: t('events.drawer.srcPort'),
              value:
                event.srcPort === undefined ? (
                  <None />
                ) : (
                  <WithButtons buttons={buttons('port', event.srcPort)}>
                    {event.srcPort}
                  </WithButtons>
                ),
            },
            ...(to === undefined
              ? []
              : [
                  {
                    term: t('events.drawer.dstIp'),
                    value: <Copyable value={to} buttons={buttons('destination.ip', to)} />,
                  },
                ]),
            ...(toPort === undefined
              ? []
              : [
                  {
                    term: t('events.drawer.dstPort'),
                    value: (
                      <WithButtons buttons={buttons('destination.port', toPort)}>
                        {toPort}
                      </WithButtons>
                    ),
                  },
                ]),
            {
              term: t('events.drawer.logsources'),
              value: (
                <ul className="flex flex-col gap-0.5 font-mono text-small">
                  {event.logsources.map((ls) => {
                    const text = Object.entries(ls)
                      .map(([key, value]) => `${key}: ${value}`)
                      .join(', ');
                    return <li key={text}>{text}</li>;
                  })}
                </ul>
              ),
            },
            {
              term: t('events.drawer.id'),
              value: <Copyable value={event.id} mono />,
            },
          ]}
        />
      </section>
      {alreadySaid ? null : (
        <section>
          <h3 className={SECTION_TITLE}>{t('events.drawer.raw')}</h3>
          <CodeBlock text={event.message} label={t('events.drawer.raw')} className="bg-code" />
          <p className="mt-1.5 text-small text-muted">
            {lineCut ?? t('events.drawer.length', { value: format.number(length) })}
          </p>
        </section>
      )}
      <section>
        <h3 className={clsx(SECTION_TITLE, 'mb-1')}>{t('events.drawer.fields')}</h3>
        <p className="mb-3 text-muted">
          {t('events.drawer.fieldsHint')}{' '}
          <Can role="analyst">
            <Link
              to={`/rules/new?event=${event.id}`}
              className="whitespace-nowrap text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
            >
              {t('events.drawer.newRule')}
            </Link>
          </Can>
        </p>
        {event.fields['log.flags'] === 'truncated' ? (
          <p className="mb-3 text-warn">{t('events.drawer.cut')}</p>
        ) : null}
        {typeof parentLogged === 'string' ? (
          <p className="mb-3 break-words text-muted">
            {t('events.drawer.parentCompleted', { logged: parentLogged })}
          </p>
        ) : null}
        <FieldsTable fields={fields} narrow={narrow} />
      </section>
    </div>
  );
}

/** A longer value scrolls in a box of its own: a script has thousands of lines here (S70). */
const LONG_VALUE = 1_000;

/**
 * The fields and their values. The values are what is read here and some are very long, so
 * the names give way: they have less room, and break between their words. The buttons come
 * after the value, as in the list above, and take room in its last line only.
 */
function FieldsTable({
  fields,
  narrow,
}: {
  fields: Array<[string, NormalizedEvent['fields'][string]]>;
  narrow: Narrow | undefined;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <table className="w-full table-fixed text-left text-small">
      <caption className="sr-only">{t('events.drawer.fields')}</caption>
      <thead className="text-muted">
        <tr className="border-b border-line">
          <th scope="col" className="w-2/5 py-2 pr-4 font-bold">
            {t('events.drawer.field')}
          </th>
          <th scope="col" className="py-2 font-bold">
            {t('events.drawer.value')}
          </th>
        </tr>
      </thead>
      <tbody>
        {fields.map(([key, value]) => (
          <tr key={key} className="border-b border-line align-top">
            <th
              scope="row"
              className="py-1.5 pr-4 font-mono font-normal [overflow-wrap:anywhere] text-muted"
            >
              <BreakableName name={key} />
            </th>
            <td className="py-1.5 font-mono break-all text-fg">
              {value === null ? (
                'null'
              ) : (
                <>
                  {String(value).length > LONG_VALUE ? (
                    <>
                      <span
                        role="region"
                        aria-label={key}
                        tabIndex={0}
                        className="relative block max-h-72 overflow-y-auto"
                      >
                        {String(value)}
                      </span>
                      <span className="mr-1 font-sans text-muted">
                        {t('events.drawer.length', { value: format.number(String(value).length) })}
                      </span>
                    </>
                  ) : (
                    <span className="mr-1">{String(value)}</span>
                  )}
                  <span className="-my-1.5 inline-flex items-center gap-1 align-middle">
                    {narrow ? <ValueButtons field={key} value={value} {...narrow} /> : null}
                    <CopyButton
                      value={String(value)}
                      label={t('events.drawer.copyField', { field: key })}
                    />
                  </span>
                </>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** A name such as `process.parent.command_line` or `CurrentDirectory`, which may go on below. */
function BreakableName({ name }: { name: string }) {
  return name.split(/(?<=[._])|(?<=[a-z])(?=[A-Z])/).map((part, index) => (
    <Fragment key={index}>
      {index > 0 ? <wbr /> : null}
      {part}
    </Fragment>
  ));
}

/** Section titles of direction D's panels: small, bold, secondary text. */
const SECTION_TITLE = 'mb-3 text-small font-bold text-muted';

/** A value with a copy button, or "None". */
function Copyable({
  value,
  mono = false,
  feminine = false,
  buttons,
}: {
  value: string | null | undefined;
  mono?: boolean;
  /** For "None" in Spanish: the name of the field is feminine. */
  feminine?: boolean;
  /** What narrows the search by the value. */
  buttons?: ReactNode;
}) {
  if (value === null || value === undefined || value === '') return <None feminine={feminine} />;
  return (
    <span className="flex items-center gap-0.5">
      <span className={mono ? 'break-all font-mono text-small' : 'break-all font-mono'}>
        {value}
      </span>
      {buttons ? <span className="ml-1.5 inline-flex">{buttons}</span> : null}
      <CopyButton value={value} />
    </span>
  );
}

function WithButtons({ buttons, children }: { buttons: ReactNode; children: ReactNode }) {
  return (
    <span className="flex items-center gap-2">
      {children}
      {buttons}
    </span>
  );
}

/** The drawer before the event loads: real field names, placeholder values. */
function EventSkeleton() {
  const { t } = useTranslation();
  const terms = [
    t('events.table.time'),
    t('events.drawer.ingestedAt'),
    t('events.table.source'),
    t('events.table.host'),
    t('events.drawer.category'),
    t('events.table.action'),
    t('events.table.outcome'),
    t('events.table.user'),
    t('events.table.srcIp'),
    t('events.drawer.srcPort'),
  ];
  const rows: Array<{ term: string; value: ReactNode }> = terms.map((term, index) => ({
    term,
    value: <SkeletonText className={lineWidth(index)} />,
  }));
  return (
    <LoadingRegion label={t('events.drawer.loading')} className="flex flex-col gap-7">
      <section>
        <h3 className={SECTION_TITLE}>{t('events.drawer.says')}</h3>
        <Skeleton className="h-16 rounded-control" />
      </section>
      <section>
        <h3 className={SECTION_TITLE}>{t('events.drawer.normalized')}</h3>
        <DescriptionList items={rows} />
      </section>
    </LoadingRegion>
  );
}
