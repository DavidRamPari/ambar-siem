/**
 * What the events found have in common (direction D): the most frequent values of a few
 * fields, each with how many events have it and the buttons that keep it or leave it out.
 * Anyone can narrow a search from here without knowing its language, and read in the box
 * how it is written.
 */
import {
  editSearch,
  MAX_COUNTED_VALUES,
  type EventValues,
  type FieldValues,
  type SearchEditor,
} from '@centinela/shared';
import { Plus, X } from 'lucide-react';
import { useId, useMemo, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { controlClass } from '../../components/ui/Fields';
import { LoadingRegion, SkeletonText } from '../../components/ui/Skeleton';
import { ErrorState, Updating } from '../../components/ui/States';
import { searchTookTooLong } from '../../lib/error-text';
import { useFormat } from '../../lib/format';
import { COMMON_FIELDS, MAX_ADDED_FIELDS, type EventConditions } from './event-search';
import { useEventValues } from './hooks';
import { ValueButtons } from './ValueButtons';

/** Values of each field before someone asks for more. */
const FEW = 5;

interface FieldsPanelProps {
  q: string;
  conditions: EventConditions;
  /** Fields added to the common ones, in the URL. */
  added: readonly string[];
  /** Names the events on screen have, to suggest one. */
  names: readonly string[];
  onSearch: (q: string) => void;
  onFields: (fields: string[]) => void;
}

export function FieldsPanel({ q, conditions, added, names, onSearch, onFields }: FieldsPanelProps) {
  const { t } = useTranslation();
  const format = useFormat();
  const titleId = useId();
  const params = useMemo(
    () => ({ ...conditions, fields: [...COMMON_FIELDS, ...added], limit: FEW }),
    [conditions, added],
  );
  const values = useEventValues(params);
  const editor = useMemo(() => editSearch(q), [q]);
  return (
    <section
      aria-labelledby={titleId}
      className="flex min-w-0 flex-col gap-4 rounded-panel border border-line bg-raised px-3.5 pt-3 pb-3.5"
    >
      <h2 id={titleId} className="text-lead font-bold text-fg">
        {t('events.values.title')}
      </h2>
      {values.data === undefined ? (
        values.isError ? (
          <ValuesFailed error={values.error} onRetry={() => values.refetch()} />
        ) : (
          <ValuesSkeleton />
        )
      ) : (
        <Updating active={values.isPlaceholderData} className="flex flex-col gap-4">
          {values.data.complete ? null : (
            <p className="text-small text-muted">
              {t('events.values.newest', { value: format.number(values.data.events) })}
            </p>
          )}
          <Fields
            values={values.data}
            conditions={conditions}
            added={added}
            editor={editor}
            onSearch={onSearch}
            onFields={onFields}
          />
        </Updating>
      )}
      {added.length < MAX_ADDED_FIELDS ? (
        <AddField
          names={names.filter((name) => !added.includes(name))}
          onAdd={(name) => onFields([...added.filter((field) => field !== name), name])}
        />
      ) : null}
    </section>
  );
}

function Fields({
  values,
  conditions,
  added,
  editor,
  onSearch,
  onFields,
}: Pick<FieldsPanelProps, 'conditions' | 'added' | 'onSearch' | 'onFields'> & {
  values: EventValues;
  editor: SearchEditor;
}) {
  const [open, setOpen] = useState<string>();
  // A common field that none of these events has says nothing; one that was asked for does.
  const shown = values.fields.filter(({ field, events }) => events > 0 || added.includes(field));
  return shown.map((field) => {
    const props = {
      field,
      total: values.events,
      editor,
      onSearch,
      onRemove: added.includes(field.field)
        ? () => onFields(added.filter((name) => name !== field.field))
        : undefined,
    };
    return open === field.field ? (
      <EveryValue
        key={field.field}
        {...props}
        conditions={conditions}
        onLess={() => setOpen(undefined)}
      />
    ) : (
      <Field
        key={field.field}
        {...props}
        onMore={field.different > field.values.length ? () => setOpen(field.field) : undefined}
      />
    );
  });
}

interface FieldProps {
  field: FieldValues;
  /** The events that were counted. */
  total: number;
  editor: SearchEditor;
  onSearch: (q: string) => void;
  onRemove: (() => void) | undefined;
}

/** A field with many of its values instead of a few. */
function EveryValue({
  field,
  conditions,
  onLess,
  ...props
}: FieldProps & { conditions: EventConditions; onLess: () => void }) {
  const params = useMemo(
    () => ({ ...conditions, fields: [field.field], limit: MAX_COUNTED_VALUES }),
    [conditions, field.field],
  );
  const all = useEventValues(params);
  // Until they arrive, and if they never do, the few there are stay.
  const [more] = all.data?.fields ?? [];
  return (
    <Updating active={all.isFetching}>
      <Field {...props} field={more?.field === field.field ? more : field} onLess={onLess} />
    </Updating>
  );
}

function Field({
  field: { field, events, different, values },
  total,
  editor,
  onSearch,
  onRemove,
  onMore,
  onLess,
}: FieldProps & { onMore?: (() => void) | undefined; onLess?: () => void }) {
  const { t } = useTranslation();
  const format = useFormat();
  const id = useId();
  return (
    <section aria-labelledby={id} className="flex min-w-0 flex-col gap-1">
      <div className="flex min-h-6 items-center gap-2">
        <h3
          id={id}
          className="min-w-0 truncate font-mono text-small font-bold text-fg"
          title={field}
        >
          {field}
        </h3>
        <span className="ml-auto shrink-0 text-small whitespace-nowrap text-muted">
          {t('events.values.different', { count: different, value: format.number(different) })}
        </span>
        {onRemove ? (
          <button
            type="button"
            aria-label={t('events.values.remove', { field })}
            title={t('events.values.remove', { field })}
            onClick={onRemove}
            className="grid size-6 shrink-0 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:bg-pressed"
          >
            <X aria-hidden="true" strokeWidth={2} className="size-3.5" />
          </button>
        ) : null}
      </div>
      {events === 0 ? <p className="text-small text-muted">{t('events.values.nobody')}</p> : null}
      <ul className="flex flex-col gap-1">
        {values.map(({ value, events: count }) => (
          <li key={value}>
            <div className="flex items-center gap-1.5">
              {/* Log content is attacker-controlled: plain text, never markup. */}
              <span className="min-w-0 flex-1 truncate font-mono text-small text-fg" title={value}>
                {value === '' ? (
                  <span className="font-sans text-muted">{t('events.values.empty')}</span>
                ) : (
                  value
                )}
              </span>
              <span className="shrink-0 text-small text-muted">{format.number(count)}</span>
              <ValueButtons field={field} value={value} editor={editor} onSearch={onSearch} />
            </div>
            <div className="h-[3px] rounded-full bg-line" aria-hidden="true">
              <div
                className="h-full rounded-full bg-muted"
                style={{ width: `${Math.max((count / Math.max(total, 1)) * 100, 1)}%` }}
              />
            </div>
          </li>
        ))}
      </ul>
      {onMore || onLess ? (
        <button
          type="button"
          onClick={onLess ?? onMore}
          className="w-fit rounded-control py-0.5 text-small font-semibold text-link hover:underline"
        >
          {onLess ? t('events.values.less') : t('events.values.more', { field })}
        </button>
      ) : null}
    </section>
  );
}

function AddField({ names, onAdd }: { names: readonly string[]; onAdd: (name: string) => void }) {
  const { t } = useTranslation();
  const [name, setName] = useState('');
  const inputId = useId();
  const listId = useId();

  function submit(event: FormEvent) {
    event.preventDefault();
    // A comma would be the end of the name in the URL.
    const field = name.replaceAll(',', '').trim();
    if (field === '') return;
    onAdd(field);
    setName('');
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-1.5 border-t border-line pt-3">
      <label htmlFor={inputId} className="text-small text-muted">
        {t('events.values.another')}
      </label>
      <span className="flex gap-1.5">
        <input
          id={inputId}
          list={listId}
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder="process.name"
          maxLength={256}
          spellCheck={false}
          autoCapitalize="none"
          autoComplete="off"
          className={`${controlClass} h-8 min-w-0 font-mono`}
        />
        <Button type="submit" size="sm" icon={Plus} aria-label={t('events.values.add')} />
      </span>
      <datalist id={listId}>
        {names.map((option) => (
          <option key={option} value={option} />
        ))}
      </datalist>
    </form>
  );
}

function ValuesFailed({ error, onRetry }: { error: unknown; onRetry: () => unknown }) {
  const { t } = useTranslation();
  // The list says the same with more words; a panel beside it only says what is missing.
  if (searchTookTooLong(error)) {
    return <p className="text-small text-muted">{t('events.values.tooMany')}</p>;
  }
  return <ErrorState error={error} onRetry={onRetry} />;
}

function ValuesSkeleton() {
  const { t } = useTranslation();
  return (
    <LoadingRegion label={t('events.values.loading')} className="flex flex-col gap-4">
      {[3, 5, 4].map((lines, index) => (
        <div key={index} className="flex flex-col gap-1.5">
          <SkeletonText className="w-1/3" />
          {Array.from({ length: lines }, (_, line) => (
            <SkeletonText key={line} className={line % 2 === 0 ? 'w-full' : 'w-4/5'} />
          ))}
        </div>
      ))}
    </LoadingRegion>
  );
}
