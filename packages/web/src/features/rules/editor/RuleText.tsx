/**
 * Where a rule is written: a plain text with the number of its lines, and a mark on those that
 * have something to fix. What is wrong is said under it, in words (`ProblemList`).
 */
import { clsx } from 'clsx';
import {
  useId,
  useImperativeHandle,
  useRef,
  type KeyboardEvent,
  type ReactNode,
  type Ref,
} from 'react';
import { useTranslation } from 'react-i18next';
import { indent, newLine, rangeOf, type } from './typing';

export interface RuleTextHandle {
  /** Takes whoever writes to the end of a line. */
  goTo: (line: number) => void;
  /** Writes where the cursor is, or over what is selected. */
  insert: (text: string) => void;
  /** Changes the first of these words in a line. */
  replaceIn: (line: number, words: string, others: string) => void;
  /** Writes a line over another one, or after it. */
  writeLine: (line: number, text: string, where: 'over' | 'after') => void;
  /** All of it, by another text. */
  replaceAll: (text: string) => void;
}

/** Those of a line of text, for the marks that go beside it. */
const TEXT = 'font-mono text-small leading-[1.5rem] max-sm:text-[16px]';
const LINE_REM = 1.5;
const PADDING_REM = 0.75;

export function RuleText({
  ref,
  value,
  onChange,
  marks,
  describedBy,
  children,
}: {
  ref: Ref<RuleTextHandle>;
  value: string;
  onChange: (text: string) => void;
  marks: ReadonlyMap<number, 'error' | 'warning'>;
  /** What is said of the text elsewhere. */
  describedBy: string;
  /** What goes at the right of the hint. */
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  const hintId = useId();
  const area = useRef<HTMLTextAreaElement>(null);
  const beside = useRef<HTMLDivElement>(null);
  const behind = useRef<HTMLDivElement>(null);
  /** After Esc, Tab leaves the text, as in any other field. */
  const leaving = useRef(false);

  useImperativeHandle(ref, () => {
    const select = (start: number, end: number) => {
      const field = area.current;
      if (field === null) return null;
      field.focus();
      field.setSelectionRange(start, end);
      return field;
    };
    return {
      goTo(line) {
        // Not selected: a letter would take the place of all of it.
        const { end } = rangeOf(value, line);
        const field = select(end, end);
        if (field === null) return;
        const height = field.scrollHeight / Math.max(1, value.split('\n').length);
        field.scrollTop = (line - 1) * height - field.clientHeight / 2;
        field.scrollLeft = 0;
      },
      insert(text) {
        if (area.current !== null) type(area.current, text);
      },
      replaceIn(line, words, others) {
        const { start, end } = rangeOf(value, line);
        const at = value.slice(start, end).indexOf(words);
        if (at === -1) return;
        const field = select(start + at, start + at + words.length);
        if (field !== null) type(field, others);
      },
      writeLine(line, text, where) {
        const { start, end } = rangeOf(value, line);
        const field = select(where === 'over' ? start : end, end);
        if (field !== null) type(field, where === 'over' ? text : `\n${text}`);
      },
      replaceAll(text) {
        const field = select(0, value.length);
        if (field === null) return;
        type(field, text);
        field.setSelectionRange(0, 0);
        field.scrollTop = 0;
      },
    };
  }, [value]);

  function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.nativeEvent.isComposing || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key === 'Escape') {
      leaving.current = true;
      return;
    }
    if (event.key === 'Tab' && !leaving.current) {
      event.preventDefault();
      indent(event.currentTarget, event.shiftKey);
    } else if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      newLine(event.currentTarget);
    }
    if (event.key !== 'Shift') leaving.current = false;
  }

  function onScroll() {
    const moved = `translateY(-${area.current?.scrollTop ?? 0}px)`;
    for (const layer of [beside.current, behind.current]) {
      if (layer !== null) layer.style.transform = moved;
    }
  }

  const lines = value.split('\n').length;
  const placeOf = (line: number) => ({ top: `${PADDING_REM + (line - 1) * LINE_REM}rem` });
  const shown = [...marks].filter(([line]) => line <= lines);

  return (
    <div className="flex flex-col gap-2">
      <div className="relative flex overflow-hidden rounded-control border border-line-strong bg-code hover:border-line-hover has-focus-visible:border-focus has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-focus">
        <div
          aria-hidden="true"
          className="relative w-12 shrink-0 select-none overflow-hidden border-r border-line"
        >
          <div ref={beside} className="absolute inset-x-0 top-0">
            <pre className={clsx('py-3 pr-2.5 text-right text-faint', TEXT)}>
              {Array.from({ length: lines }, (_, i) => i + 1).join('\n')}
            </pre>
            {shown.map(([line, severity]) => (
              <span
                key={line}
                data-mark={severity}
                style={placeOf(line)}
                className={clsx(
                  'absolute inset-x-0 border-l-4 bg-code pr-2.5 text-right font-bold',
                  severity === 'error' ? 'border-danger text-danger' : 'border-warn text-warn',
                  TEXT,
                )}
              >
                {line}
              </span>
            ))}
          </div>
        </div>
        <div className="relative min-w-0 flex-1">
          <div aria-hidden="true" className="absolute inset-0 overflow-hidden">
            <div ref={behind} className="absolute inset-x-0 top-0">
              {shown.map(([line]) => (
                <span
                  key={line}
                  style={placeOf(line)}
                  className="absolute inset-x-0 h-[1.5rem] bg-pressed"
                />
              ))}
            </div>
          </div>
          <textarea
            ref={area}
            aria-label={t('ruleEditor.text')}
            aria-describedby={`${hintId} ${describedBy}`}
            aria-invalid={shown.some(([, severity]) => severity === 'error') || undefined}
            value={value}
            onChange={(event) => onChange(event.target.value)}
            onKeyDown={onKeyDown}
            onScroll={onScroll}
            onBlur={() => {
              leaving.current = false;
            }}
            wrap="off"
            spellCheck={false}
            autoCapitalize="off"
            autoComplete="off"
            autoCorrect="off"
            className={clsx(
              'relative block h-[min(36rem,70vh)] min-h-[14rem] w-full resize-y overflow-auto whitespace-pre bg-transparent px-3 py-3 text-fg outline-none',
              TEXT,
            )}
          />
        </div>
      </div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 text-small text-muted">
        {/* Nobody presses Esc on a phone. */}
        <p id={hintId} className="max-sm:hidden">
          {t('ruleEditor.textHint')}
        </p>
        {children}
      </div>
    </div>
  );
}
