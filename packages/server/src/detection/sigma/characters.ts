/**
 * Sets of characters, for the classes of a regular expression (ARCHITECTURE §5.6). `[^a]` takes
 * more than a million of them, so they are ranges of codes and never a list.
 */

/** In order, and without two that touch. */
export type Characters = ReadonlyArray<readonly [first: number, last: number]>;

export const LAST_CODE = 0x10ffff;

export const oneCharacter = (code: number): Characters => [[code, code]];

/** How many of some numbers in order go up to another one, itself included. */
export function countUpTo(numbers: readonly number[], limit: number): number {
  let [low, high] = [0, numbers.length];
  while (low < high) {
    const middle = (low + high) >>> 1;
    if ((numbers[middle] ?? 0) <= limit) low = middle + 1;
    else high = middle;
  }
  return low;
}

export function anyOf(...sets: readonly Characters[]): Characters {
  const all: Array<[first: number, last: number]> = [];
  for (const [first, last] of sets.flat().sort(([a], [b]) => a - b)) {
    const before = all.at(-1);
    if (before && first <= before[1] + 1) before[1] = Math.max(before[1], last);
    else all.push([first, last]);
  }
  return all;
}

export function allBut(set: Characters): Characters {
  const starts = [0, ...set.map(([, last]) => last + 1)];
  const ends = [...set.map(([first]) => first - 1), LAST_CODE];
  return starts.flatMap((first, i) => {
    const last = ends[i] ?? 0;
    return first <= last ? [[first, last] as const] : [];
  });
}

/** The letters that have other cases, in order, and which ones. */
interface Cases {
  readonly letters: readonly number[];
  readonly others: ReadonlyMap<number, readonly number[]>;
}

/** Letters have a case in the first two planes of Unicode only. */
const LAST_LETTER = 0x1ffff;

function readCases(): Cases {
  const byCapital = new Map<string, number[]>();
  for (let code = 0; code <= LAST_LETTER; code += 1) {
    const text = String.fromCodePoint(code);
    const lower = text.toLowerCase();
    const capital = lower.toUpperCase();
    if (lower === text && capital === text) continue;
    const same = byCapital.get(capital);
    if (same) same.push(code);
    else byCapital.set(capital, [code]);
  }
  const others = new Map<number, readonly number[]>();
  for (const codes of byCapital.values()) {
    for (const code of codes) {
      // `ı` has the capital of `i`, and it is another letter all the same.
      const like = new RegExp(`^${String.fromCodePoint(code)}$`, 'iu');
      const same = codes.filter((other) => like.test(String.fromCodePoint(other)));
      if (same.length > 1) others.set(code, same);
    }
  }
  return { letters: [...others.keys()].sort((a, b) => a - b), others };
}

let cases: Cases | undefined;

/** With their other cases: RE2 has `ſ` for one of `s`, and the sign of the kelvin for one of `k`. */
export function inAnyCase(set: Characters): Characters {
  const { letters, others } = (cases ??= readCases());
  const more = set.flatMap(([first, last]) =>
    letters
      .slice(countUpTo(letters, first - 1), countUpTo(letters, last))
      .flatMap((letter) => others.get(letter) ?? []),
  );
  return anyOf(set, ...more.map(oneCharacter));
}

const DIGITS: Characters = [[0x30, 0x39]];
const CAPITALS: Characters = [[0x41, 0x5a]];
const SMALL: Characters = [[0x61, 0x7a]];
const LETTERS = anyOf(CAPITALS, SMALL);
const WORD = anyOf(DIGITS, LETTERS, oneCharacter(0x5f));

/** `\d`, `\s` and `\w`. The spaces have no vertical tab, and those of POSIX do. */
const PERL: ReadonlyMap<string, Characters> = new Map([
  ['d', DIGITS],
  ['s', anyOf([[0x09, 0x0a]], [[0x0c, 0x0d]], oneCharacter(0x20))],
  ['w', WORD],
]);

const POSIX: ReadonlyMap<string, Characters> = new Map([
  ['alnum', anyOf(DIGITS, LETTERS)],
  ['alpha', LETTERS],
  ['ascii', [[0x00, 0x7f]]],
  ['blank', anyOf(oneCharacter(0x09), oneCharacter(0x20))],
  ['cntrl', anyOf([[0x00, 0x1f]], oneCharacter(0x7f))],
  ['digit', DIGITS],
  ['graph', [[0x21, 0x7e]]],
  ['lower', SMALL],
  ['print', [[0x20, 0x7e]]],
  ['punct', anyOf([[0x21, 0x2f]], [[0x3a, 0x40]], [[0x5b, 0x60]], [[0x7b, 0x7e]])],
  ['space', anyOf([[0x09, 0x0d]], oneCharacter(0x20))],
  ['upper', CAPITALS],
  ['word', WORD],
  ['xdigit', anyOf(DIGITS, [[0x41, 0x46]], [[0x61, 0x66]])],
]);

const CATEGORY = /^(?:Any|[LMNPSZ][a-z]?|C[cfos])$/;
/** What `C` is for RE2: without the codes that are nothing yet. */
const CONTROL = '[\\p{Cc}\\p{Cf}\\p{Co}\\p{Cs}]';

/** A category or a script of Unicode, like `Lu` or `Greek`, which JavaScript knows one by one. */
function readUnicode(name: string): Characters | undefined {
  if (!/^\w+$/.test(name)) return undefined;
  const property = CATEGORY.test(name) ? name : `Script=${name}`;
  let one: RegExp;
  try {
    one = new RegExp(`^${name === 'C' ? CONTROL : `\\p{${property}}`}$`, 'u');
  } catch {
    return undefined;
  }
  const ranges: Array<[first: number, last: number]> = [];
  for (let code = 0; code <= LAST_CODE; code += 1) {
    if (!one.test(String.fromCodePoint(code))) continue;
    const before = ranges.at(-1);
    if (before?.[1] === code - 1) before[1] = code;
    else ranges.push([code, code]);
  }
  return ranges;
}

const NAMED = {
  perl: (name: string) => PERL.get(name),
  posix: (name: string) => POSIX.get(name),
  unicode: readUnicode,
};

const known = new Map<string, Characters>();

/** Those that have a name, or all but those; null when there is no such name. */
export function charactersCalled(
  kind: keyof typeof NAMED,
  name: string,
  how: { readonly isOut: boolean; readonly ignoreCase: boolean },
): Characters | null {
  const key = `${kind}/${name}/${how.isOut}/${how.ignoreCase}`;
  let set = known.get(key);
  if (set === undefined) {
    if (how.isOut) {
      const those = charactersCalled(kind, name, { ...how, isOut: false });
      if (those) set = allBut(those);
    } else {
      const those = NAMED[kind](name);
      if (those) set = how.ignoreCase ? inAnyCase(those) : those;
    }
    if (set === undefined) return null;
    known.set(key, set);
  }
  return set;
}
