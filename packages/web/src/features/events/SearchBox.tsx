/**
 * The search box of Events (S20): the search language with its fields and operators in
 * colour, a mistake pointed at before anything is asked, and examples to start from.
 *
 * The text is there twice, in the same place: a copy with the colours, hidden from
 * assistive technology, and over it the field that is typed in, with transparent letters.
 * Both have the same type and padding. The copy gives the box its height, so a long search
 * goes on in a second line instead of out of sight.
 */
import { MAX_SEARCH_LENGTH, parseSearch, searchMarks, type SearchError } from '@centinela/shared';
import { clsx } from 'clsx';
import { CircleHelp, Search, X } from 'lucide-react';
import {
  useEffect,
  useId,
  useRef,
  useState,
  type ChangeEvent,
  type KeyboardEvent,
  type ReactNode,
  type Ref,
} from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { FOLDED_FILTERS } from '../../components/ui/FilterControls';

/** Type and padding of the text, for the field and for the copy with the colours. */
const TEXT =
  'col-start-1 row-start-1 py-[6.5px] pr-[66px] pl-9 font-mono text-body whitespace-pre-wrap wrap-break-word max-sm:text-[16px]';

const mistakeIn = (text: string): SearchError | undefined => {
  const parsed = parseSearch(text);
  return parsed.ok ? undefined : parsed.error;
};

export function SearchBox({
  q,
  onSearch,
  ready,
  actions,
  children,
}: {
  /** What is being searched for; the box follows it. */
  q: string;
  onSearch: (q: string) => void;
  /** The box takes the cursor each time that this is another one. */
  ready?: string | undefined;
  /** Buttons after "Search". */
  actions?: ReactNode;
  /** What those buttons open, under the box. */
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  const [asked, setAsked] = useState(q);
  const [text, setText] = useState(q);
  // Pointed at when the search is asked for, not while it is being written; from then on it
  // goes away as soon as it is corrected.
  const [checked, setChecked] = useState(q !== '');
  const [help, setHelp] = useState(false);
  const field = useRef<HTMLTextAreaElement>(null);
  const boxId = useId();
  const problemId = useId();
  const helpId = useId();
  if (q !== asked) {
    setAsked(q);
    setText(q);
    setChecked(q !== '');
  }
  const problem = checked ? mistakeIn(text) : undefined;
  useEffect(() => {
    if (ready !== undefined) field.current?.focus();
  }, [ready]);

  function search(next: string) {
    const mistake = mistakeIn(next);
    setChecked(true);
    if (mistake === undefined) {
      onSearch(next.trim());
      return;
    }
    field.current?.focus();
    field.current?.setSelectionRange(mistake.position, mistake.position + 1);
  }

  function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key !== 'Enter' || event.nativeEvent.isComposing) return;
    event.preventDefault();
    search(text);
  }

  return (
    <div role="search" aria-label={t('events.search.form')} className="mb-3 flex flex-col gap-2">
      <div className="flex flex-wrap items-start gap-2">
        <div className="relative grid min-w-0 flex-[1_1_14rem] rounded-control border border-line-strong bg-raised hover:border-line-hover has-[textarea:focus-visible]:border-focus has-aria-invalid:border-danger">
          <label htmlFor={boxId} className="sr-only">
            {t('events.search.label')}
          </label>
          <Search
            aria-hidden="true"
            strokeWidth={1.8}
            className="pointer-events-none absolute top-[8.5px] left-3 size-4 text-muted"
          />
          <ColouredText text={text} problem={problem} />
          <SearchField
            ref={field}
            id={boxId}
            value={text}
            invalid={problem !== undefined}
            describedBy={problem ? problemId : undefined}
            onChange={setText}
            onEnter={search}
            onKeyDown={onKeyDown}
          />
          <div className="absolute top-[3px] right-[3px] flex">
            {text === '' ? null : (
              <BoxButton
                label={t('events.search.clear')}
                onClick={() => {
                  setText('');
                  field.current?.focus();
                  if (q !== '') onSearch('');
                }}
              >
                <X aria-hidden="true" strokeWidth={1.75} className="size-4" />
              </BoxButton>
            )}
            <BoxButton
              label={t('events.search.help')}
              expanded={help}
              controls={helpId}
              onClick={() => setHelp(!help)}
            >
              <CircleHelp aria-hidden="true" strokeWidth={1.75} className="size-4" />
            </BoxButton>
          </div>
        </div>
        <Button variant="primary" onClick={() => search(text)}>
          {t('common.search')}
        </Button>
        {actions}
      </div>
      {problem ? (
        <p id={problemId} role="alert" className="text-small text-danger">
          {t('events.search.problemAt', {
            problem: t(`events.search.problems.${problem.code}`),
            value: problem.position + 1,
          })}
        </p>
      ) : null}
      {help ? (
        <SearchHelp
          id={helpId}
          onPick={(example) => {
            setText(example);
            setChecked(false);
            field.current?.focus();
          }}
        />
      ) : null}
      {children}
    </div>
  );
}

function SearchField({
  ref,
  id,
  value,
  invalid,
  describedBy,
  onChange,
  onEnter,
  onKeyDown,
}: {
  ref: Ref<HTMLTextAreaElement>;
  id: string;
  value: string;
  invalid: boolean;
  describedBy: string | undefined;
  onChange: (text: string) => void;
  onEnter: (text: string) => void;
  onKeyDown: (event: KeyboardEvent<HTMLTextAreaElement>) => void;
}) {
  const { t } = useTranslation();

  function change(event: ChangeEvent<HTMLTextAreaElement>) {
    // A search is one line: a line break that is pasted is a space.
    const line = event.target.value.replaceAll(/(?<!\s)\s*\n\s*/g, ' ');
    onChange(line);
    // The keyboard of some phones writes a line break and never says that Enter was pressed.
    const input = event.nativeEvent;
    if (input instanceof InputEvent && input.inputType === 'insertLineBreak') onEnter(line);
  }

  return (
    <textarea
      ref={ref}
      id={id}
      rows={1}
      className={clsx(
        TEXT,
        'z-0 h-full w-full resize-none overflow-hidden rounded-control bg-transparent text-transparent caret-fg placeholder:truncate placeholder:font-sans placeholder:text-faint',
      )}
      placeholder={t('events.search.placeholder')}
      value={value}
      onChange={change}
      onKeyDown={onKeyDown}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      enterKeyHint="search"
      spellCheck={false}
      autoComplete="off"
      autoCapitalize="none"
      maxLength={MAX_SEARCH_LENGTH}
    />
  );
}

function BoxButton({
  label,
  expanded,
  controls,
  onClick,
  children,
}: {
  label: string;
  expanded?: boolean;
  controls?: string;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      aria-expanded={expanded}
      aria-controls={expanded ? controls : undefined}
      onClick={onClick}
      className="z-0 grid size-[27px] place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:bg-pressed"
    >
      {children}
    </button>
  );
}

interface Piece {
  text: string;
  className?: string;
}

/** The text in pieces: names of fields, operators, the rest, and the mistake underlined. */
function pieces(text: string, problem: SearchError | undefined): Piece[] {
  const cuts = searchMarks(text).map(({ kind, start, end }) => ({
    start,
    end,
    className: kind === 'field' ? 'text-link' : 'text-accent-text',
  }));
  if (problem && problem.position < text.length) {
    const start = problem.position;
    const className = 'text-danger underline decoration-wavy underline-offset-4';
    cuts.push({ start, end: start + 1, className });
  }
  const all: Piece[] = [];
  let at = 0;
  for (const { start, end, className } of cuts.sort((a, b) => a.start - b.start)) {
    // The mistake can be the colon after a name, never part of it.
    if (start < at) continue;
    all.push({ text: text.slice(at, start) }, { text: text.slice(start, end), className });
    at = end;
  }
  return [...all, { text: text.slice(at) }].filter((piece) => piece.text !== '');
}

function ColouredText({ text, problem }: { text: string; problem: SearchError | undefined }) {
  return (
    <div
      aria-hidden="true"
      // Safari on iOS gives the text of a field three more pixels at each side.
      className={clsx(TEXT, 'min-w-0 text-fg supports-[-webkit-touch-callout:none]:mx-[3px]')}
      data-search-copy=""
    >
      {pieces(text, problem).map((piece, index) => (
        <span key={index} className={piece.className}>
          {piece.text}
        </span>
      ))}
      {/* An empty box is as tall as one with a line of text. */}
      {'\u200b'}
    </div>
  );
}

/** What each way of writing finds, by examples that go into the box. */
const EXAMPLES = [
  ['words', 'failed password'],
  ['phrase', '"Failed password"'],
  ['field', 'user:root'],
  ['list', 'user:(root or admin) not host:web-*'],
  ['network', 'ip:203.0.113.0/24'],
  ['number', 'sc-status>=500'],
  ['present', 'process.name:*'],
] as const;

function SearchHelp({ id, onPick }: { id: string; onPick: (example: string) => void }) {
  const { t } = useTranslation();
  return (
    <div id={id} className={FOLDED_FILTERS}>
      <p className="mb-2 max-w-prose text-muted">{t('events.search.examples.intro')}</p>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-[auto_minmax(0,1fr)] sm:items-baseline">
        {EXAMPLES.map(([key, example]) => (
          <div key={key} className="contents max-sm:flex max-sm:flex-col max-sm:gap-0.5">
            <dt>
              <button
                type="button"
                onClick={() => onPick(example)}
                aria-label={t('events.search.examples.use', { example })}
                className="-mx-1.5 rounded-control px-1.5 py-0.5 text-left font-mono hover:bg-hover active:bg-pressed"
              >
                {pieces(example, undefined).map((piece, index) => (
                  <span key={index} className={piece.className}>
                    {piece.text}
                  </span>
                ))}
              </button>
            </dt>
            <dd className="text-muted">{t(`events.search.examples.${key}`)}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
