/**
 * The audit log of Microsoft 365 as Purview exports it (S73): a table in text (CSV) in which one
 * column, `AuditData`, has each record as JSON. That column is what its parser reads, one in each
 * line. `Search-UnifiedAuditLog | Export-Csv` writes it too, with other columns around it.
 */
const COLUMN = 'auditdata';
const SEPARATORS = [',', ';', '\t'] as const;

export interface Table {
  separator: string;
  /** Which of its columns has the records. */
  column: number;
  /** How many rows are before the first record. */
  before: number;
}

/** What may be before the names of the columns: their type, for PowerShell, or `sep=;`, for Excel. */
const BEFORE_NAMES = /^(?:#TYPE|"?sep=)/i;

const nameOf = (cell: string) =>
  cell
    .trim()
    .replace(/^"(.*)"$/, '$1')
    .toLowerCase();

/** What the first lines of a file say, if it is such a table. */
export function tableOf(text: string): Table | undefined {
  const before = BEFORE_NAMES.test(text) ? 2 : 1;
  const header = text.split('\n', before).at(-1) ?? '';
  for (const separator of SEPARATORS) {
    const column = header.split(separator).map(nameOf).indexOf(COLUMN);
    if (column !== -1) return { separator, column, before };
  }
  return undefined;
}

/** Takes the table as it comes, and gives the records that it has whole, each in its line. */
export function recordsOf({ separator, column, before }: Table): (text: string) => string {
  let row = 0;
  let at = 0;
  let record = '';
  let quoted = false;
  /** After a quote that ends a value, unless the next one says that it was one of its letters. */
  let ended = false;
  return (text) => {
    let lines = '';
    for (const letter of text) {
      if (letter === '"') {
        if (ended && at === column) record += letter;
        ended = quoted;
        quoted = !quoted;
        continue;
      }
      ended = false;
      if (quoted) {
        // Between the parts of a JSON a line break says the same as a space.
        if (at === column) record += letter === '\n' || letter === '\r' ? ' ' : letter;
      } else if (letter === separator) {
        at += 1;
      } else if (letter === '\n') {
        if (row >= before && record !== '') lines += `${record}\n`;
        row += 1;
        at = 0;
        record = '';
      } else if (at === column && letter !== '\r') {
        record += letter;
      }
    }
    return lines;
  };
}
