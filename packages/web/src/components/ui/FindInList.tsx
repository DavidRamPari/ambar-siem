/**
 * For a list that the page has whole, such as the hosts or the tokens of a company of eighty
 * machines (S48): once there are many, a box to find one of them, and a hundred at a time.
 */
import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { MANY_ROWS, ROWS_AT_ONCE, findRows } from '../../lib/find-rows';
import { TextField } from './Fields';
import { LoadMore } from './LoadMore';
import { EmptyState } from './States';

export function FindInList<T>({
  rows,
  textOf,
  label,
  className,
  children,
}: {
  rows: readonly T[];
  /** What a row can be found by: what the list shows of it. */
  textOf: (row: T) => string;
  /** What the box says, such as "Find a host". */
  label: string;
  /** For the box and what goes under the list, where the list has no margin of its own. */
  className?: string;
  children: (rows: T[]) => ReactNode;
}) {
  const { t } = useTranslation();
  const [typed, setTyped] = useState('');
  const [pages, setPages] = useState(1);
  const found = findRows(rows, textOf, typed);
  const shown = Math.min(found.length, pages * ROWS_AT_ONCE);

  return (
    <>
      {rows.length > MANY_ROWS || typed !== '' ? (
        <div role="search" className={className}>
          <TextField
            hideLabel
            type="search"
            label={label}
            placeholder={label}
            value={typed}
            maxLength={200}
            className="mb-3 sm:max-w-xs"
            onChange={(event) => {
              setTyped(event.target.value);
              setPages(1);
            }}
          />
        </div>
      ) : null}
      {/* Said aloud when it changes, for whoever does not see the list get shorter. */}
      <p role="status" className="sr-only">
        {typed.trim() === '' ? '' : t('common.found', { count: found.length })}
      </p>
      {found.length === 0 && rows.length > 0 ? (
        <div className={className}>
          <EmptyState compact title={t('common.nothingFound', { text: typed.trim() })} />
        </div>
      ) : (
        children(found.slice(0, shown))
      )}
      {found.length > ROWS_AT_ONCE ? (
        <div className={className}>
          <LoadMore
            shown={shown}
            hasMore={shown < found.length}
            loading={false}
            onLoadMore={() => setPages(pages + 1)}
          />
        </div>
      ) : null}
    </>
  );
}
