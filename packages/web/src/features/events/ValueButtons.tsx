/**
 * The two buttons beside a value of an event: keep the events that have it, or leave them
 * out (direction D). They change the text of the search, so what they did can be read,
 * corrected and saved; pressing one again takes it back.
 */
import type { SearchEditor, ValueUse } from '@centinela/shared';
import { clsx } from 'clsx';
import { Minus, Plus } from 'lucide-react';
import { useTranslation } from 'react-i18next';

/** A long value is told apart by its beginning. */
const MAX_NAME_LENGTH = 80;

export function ValueButtons({
  field,
  value,
  editor,
  onSearch,
}: {
  /** As the search language names it. */
  field: string;
  value: string | number | boolean;
  editor: SearchEditor;
  onSearch: (q: string) => void;
}) {
  const { t } = useTranslation();
  const text = String(value);
  const name = {
    field,
    value: text.length > MAX_NAME_LENGTH ? `${text.slice(0, MAX_NAME_LENGTH)}…` : text,
  };
  const use = editor.useOf(field, value);
  const button = (kind: ValueUse, label: string) => {
    const pressed = use === kind;
    const Icon = kind === 'kept' ? Plus : Minus;
    return (
      <button
        type="button"
        aria-pressed={pressed}
        aria-label={label}
        title={label}
        onClick={() => onSearch(editor.toggle(field, value, kind))}
        className={clsx(
          'grid size-6 place-items-center rounded-control transition-colors duration-100 active:bg-pressed',
          pressed
            ? 'bg-selected text-accent-text ring-1 ring-accent-edge ring-inset'
            : 'text-muted hover:bg-hover hover:text-fg',
        )}
      >
        <Icon aria-hidden="true" strokeWidth={2} className="size-3.5" />
      </button>
    );
  };
  return (
    <span className="inline-flex shrink-0 gap-px">
      {button('kept', t('events.values.keep', name))}
      {button('left_out', t('events.values.leaveOut', name))}
    </span>
  );
}
