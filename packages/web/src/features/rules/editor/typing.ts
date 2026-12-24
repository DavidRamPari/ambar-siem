/**
 * What the keyboard does in the text of a rule, beyond letters: YAML is lined up with spaces, so
 * a new line begins where it has to and Tab moves what is selected. All of it is written as if it
 * had been typed, so that it can be undone.
 */
const STEP = 4;

/** Replaces what is selected, or writes where the cursor is. */
export function type(area: HTMLTextAreaElement, text: string): void {
  area.focus();
  // It is the only way to write into the history of a field, and every browser has it.
  if (typeof document.execCommand === 'function' && document.execCommand('insertText', false, text))
    return;
  area.setRangeText(text, area.selectionStart, area.selectionEnd, 'end');
  area.dispatchEvent(new Event('input', { bubbles: true }));
}

const lineStart = (text: string, at: number): number => text.lastIndexOf('\n', at - 1) + 1;

function lineEnd(text: string, at: number): number {
  const end = text.indexOf('\n', at);
  return end === -1 ? text.length : end;
}

const indentOf = (line: string): number => line.length - line.trimStart().length;

/** A new line as far in as this one, or a step further after what opens a group. */
export function newLine(area: HTMLTextAreaElement): void {
  const { value, selectionStart } = area;
  const before = value.slice(lineStart(value, selectionStart), selectionStart);
  const deeper = before.trimEnd().endsWith(':') ? STEP : 0;
  type(area, `\n${' '.repeat(indentOf(before) + deeper)}`);
}

/** Tab: to the next stop, or the lines that are selected a step further in or out. */
export function indent(area: HTMLTextAreaElement, out: boolean): void {
  const { value, selectionStart, selectionEnd } = area;
  const start = lineStart(value, selectionStart);
  if (!out && selectionStart === selectionEnd) {
    type(area, ' '.repeat(STEP - ((selectionStart - start) % STEP)));
    return;
  }
  const end = lineEnd(value, selectionEnd);
  const lines = value.slice(start, end).split('\n');
  const moved = lines.map((line) => {
    if (!out) return line === '' ? line : ' '.repeat(STEP) + line;
    return line.slice(Math.min(STEP, indentOf(line)));
  });
  const text = moved.join('\n');
  if (text === value.slice(start, end)) return;
  area.setSelectionRange(start, end);
  type(area, text);
  if (lines.length > 1) area.setSelectionRange(start, start + text.length);
}

/** Where a line of the text begins and ends; the last one when there are not so many. */
export function rangeOf(text: string, line: number): { start: number; end: number } {
  let start = 0;
  for (let n = 1; n < line; n += 1) {
    const next = text.indexOf('\n', start);
    if (next === -1) break;
    start = next + 1;
  }
  return { start, end: lineEnd(text, start) };
}
