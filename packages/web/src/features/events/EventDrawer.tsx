import { clsx } from 'clsx';
import {
  PARENT_COMMAND_LINE_LOGGED,
  type NormalizedEvent,
  type SearchEditor,
} from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { useEvent } from '../../api/hooks';
import type { ReactNode } from 'react';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyButton } from '../../components/ui/CopyButton';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { None } from '../../components/ui/None';
import { Drawer } from '../../components/ui/Drawer';
import { LoadingRegion, Skeleton, SkeletonText } from '../../components/ui/Skeleton';
import { lineWidth } from '../../components/ui/skeleton-widths';
import { ErrorState } from '../../components/ui/States';
import { useFormat } from '../../lib/format';
import { OutcomeLabel } from './OutcomeLabel';
import { displayUser } from '../alerts/entities';
import { ValueButtons } from './ValueButtons';

/** The search on the page, which the values of the event can narrow. */
interface Narrow {
  editor: SearchEditor;
  onSearch: (q: string) => void;
}

/**
 * Event detail: normalized fields, the rule-matching field view and the raw message. Each
 * value can be copied, kept in the search or left out of it.
 */
export function EventDrawer({
  id,
  onClose,
  ...narrow
}: Narrow & { id: string; onClose: () => void }) {
  const { t } = useTranslation();
  const event = useEvent(id);
  return (
    <Drawer title={t('events.drawer.title')} onClose={onClose}>
      {event.data !== undefined ? (
        <EventDetail event={event.data} {...narrow} />
      ) : event.isError ? (
        <ErrorState error={event.error} onRetry={() => event.refetch()} />
      ) : (
        <EventSkeleton />
      )}
    </Drawer>
  );
}

function EventDetail({ event, ...narrow }: Narrow & { event: NormalizedEvent }) {
  const { t } = useTranslation();
  const buttons = (field: string, value: string | number | undefined) =>
    value === undefined ? null : <ValueButtons field={field} value={value} {...narrow} />;
  const format = useFormat();
  const fields = Object.entries(event.fields).sort(([a], [b]) => a.localeCompare(b));
  const parentLogged = event.fields[PARENT_COMMAND_LINE_LOGGED];
  return (
    <div className="flex flex-col gap-7">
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
      <section>
        <h3 className={SECTION_TITLE}>{t('events.drawer.raw')}</h3>
        <CodeBlock text={event.message} label={t('events.drawer.raw')} className="bg-code" />
        <p className="mt-1.5 text-small text-muted">
          {t('events.drawer.length', { value: format.number(event.message.length) })}
        </p>
      </section>
      <section>
        <h3 className={clsx(SECTION_TITLE, 'mb-1')}>{t('events.drawer.fields')}</h3>
        <p className="mb-3 text-muted">{t('events.drawer.fieldsHint')}</p>
        {typeof parentLogged === 'string' ? (
          <p className="mb-3 break-words text-muted">
            {t('events.drawer.parentCompleted', { logged: parentLogged })}
          </p>
        ) : null}
        <div className="relative overflow-x-auto">
          <table className="w-full text-left text-small">
            <caption className="sr-only">{t('events.drawer.fields')}</caption>
            <thead className="text-muted">
              <tr className="border-b border-line">
                <th scope="col" className="py-2 pr-4 font-bold">
                  {t('events.drawer.field')}
                </th>
                <th scope="col" className="py-2 font-bold">
                  {t('events.drawer.value')}
                </th>
                <th scope="col" className="py-2 pl-2">
                  <span className="sr-only">{t('events.drawer.actions')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {fields.map(([key, value]) => (
                <tr key={key} className="border-b border-line align-top">
                  <th
                    scope="row"
                    className="whitespace-nowrap py-1.5 pr-4 font-mono font-normal text-muted"
                  >
                    {key}
                  </th>
                  <td className="break-all py-1.5 font-mono text-fg">
                    {value === null ? 'null' : String(value)}
                  </td>
                  <td className="py-0.5 pl-2 whitespace-nowrap">
                    {value === null ? null : (
                      <span className="flex items-center justify-end gap-1">
                        <ValueButtons field={key} value={value} {...narrow} />
                        <CopyButton
                          value={String(value)}
                          label={t('events.drawer.copyField', { field: key })}
                        />
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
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
        <h3 className={SECTION_TITLE}>{t('events.drawer.normalized')}</h3>
        <DescriptionList items={rows} />
      </section>
      <section>
        <h3 className={SECTION_TITLE}>{t('events.drawer.raw')}</h3>
        <Skeleton className="h-16 rounded-control" />
      </section>
    </LoadingRegion>
  );
}
