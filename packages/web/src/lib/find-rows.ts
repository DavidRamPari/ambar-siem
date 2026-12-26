/** Finding rows in a list that the page has whole (`components/ui/FindInList.tsx`, S48). */

/** With no more than these, all of them are in sight and a box is one more thing to read. */
export const MANY_ROWS = 12;
export const ROWS_AT_ONCE = 100;

/** The rows whose text has every word, in any order and whatever their capitals. */
export function findRows<T>(rows: readonly T[], textOf: (row: T) => string, typed: string): T[] {
  const words = typed.trim().toLocaleLowerCase().split(/\s+/);
  return rows.filter((row) => {
    const text = textOf(row).toLocaleLowerCase();
    return words.every((word) => text.includes(word));
  });
}
