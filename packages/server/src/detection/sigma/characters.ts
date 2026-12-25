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

/**
 * The scripts of Unicode 17, by the names that RE2 has for them, which are the long ones: `Greek`
 * and not `Grek`. Those that this version of Node does not know yet are left out as they are read.
 */
export const SCRIPTS: readonly string[] = [
  ...['Adlam', 'Ahom', 'Anatolian_Hieroglyphs', 'Arabic', 'Armenian', 'Avestan', 'Balinese'],
  ...['Bamum', 'Bassa_Vah', 'Batak', 'Bengali', 'Beria_Erfe', 'Bhaiksuki', 'Bopomofo', 'Brahmi'],
  ...['Braille', 'Buginese', 'Buhid', 'Canadian_Aboriginal', 'Carian', 'Caucasian_Albanian'],
  ...['Chakma', 'Cham', 'Cherokee', 'Chorasmian', 'Common', 'Coptic', 'Cuneiform', 'Cypriot'],
  ...['Cypro_Minoan', 'Cyrillic', 'Deseret', 'Devanagari', 'Dives_Akuru', 'Dogra', 'Duployan'],
  ...['Egyptian_Hieroglyphs', 'Elbasan', 'Elymaic', 'Ethiopic', 'Garay', 'Georgian'],
  ...['Glagolitic', 'Gothic', 'Grantha', 'Greek', 'Gujarati', 'Gunjala_Gondi', 'Gurmukhi'],
  ...['Gurung_Khema', 'Han', 'Hangul', 'Hanifi_Rohingya', 'Hanunoo', 'Hatran', 'Hebrew'],
  ...['Hiragana', 'Imperial_Aramaic', 'Inherited', 'Inscriptional_Pahlavi'],
  ...['Inscriptional_Parthian', 'Javanese', 'Kaithi', 'Kannada', 'Katakana', 'Kawi', 'Kayah_Li'],
  ...['Kharoshthi', 'Khitan_Small_Script', 'Khmer', 'Khojki', 'Khudawadi', 'Kirat_Rai', 'Lao'],
  ...['Latin', 'Lepcha', 'Limbu', 'Linear_A', 'Linear_B', 'Lisu', 'Lycian', 'Lydian', 'Mahajani'],
  ...['Makasar', 'Malayalam', 'Mandaic', 'Manichaean', 'Marchen', 'Masaram_Gondi', 'Medefaidrin'],
  ...['Meetei_Mayek', 'Mende_Kikakui', 'Meroitic_Cursive', 'Meroitic_Hieroglyphs', 'Miao'],
  ...['Modi', 'Mongolian', 'Mro', 'Multani', 'Myanmar', 'Nabataean', 'Nag_Mundari'],
  ...['Nandinagari', 'New_Tai_Lue', 'Newa', 'Nko', 'Nushu', 'Nyiakeng_Puachue_Hmong', 'Ogham'],
  ...['Ol_Chiki', 'Ol_Onal', 'Old_Hungarian', 'Old_Italic', 'Old_North_Arabian', 'Old_Permic'],
  ...['Old_Persian', 'Old_Sogdian', 'Old_South_Arabian', 'Old_Turkic', 'Old_Uyghur', 'Oriya'],
  ...['Osage', 'Osmanya', 'Pahawh_Hmong', 'Palmyrene', 'Pau_Cin_Hau', 'Phags_Pa', 'Phoenician'],
  ...['Psalter_Pahlavi', 'Rejang', 'Runic', 'Samaritan', 'Saurashtra', 'Sharada', 'Shavian'],
  ...['Siddham', 'Sidetic', 'SignWriting', 'Sinhala', 'Sogdian', 'Sora_Sompeng', 'Soyombo'],
  ...['Sundanese', 'Sunuwar', 'Syloti_Nagri', 'Syriac', 'Tagalog', 'Tagbanwa', 'Tai_Le'],
  ...['Tai_Tham', 'Tai_Viet', 'Tai_Yo', 'Takri', 'Tamil', 'Tangsa', 'Tangut', 'Telugu', 'Thaana'],
  ...['Thai', 'Tibetan', 'Tifinagh', 'Tirhuta', 'Todhri', 'Tolong_Siki', 'Toto', 'Tulu_Tigalari'],
  ...['Ugaritic', 'Vai', 'Vithkuqi', 'Wancho', 'Warang_Citi', 'Yezidi', 'Yi', 'Zanabazar_Square'],
];

/**
 * The categories of two letters, but for the surrogates (`Cs`) and for the codes that are nothing
 * yet, which RE2 has no name for. A category of one letter is all those that begin with it.
 */
export const CATEGORIES: readonly string[] = [
  ...['Lu', 'Ll', 'Lt', 'Lm', 'Lo', 'Mn', 'Mc', 'Me', 'Nd', 'Nl', 'No', 'Pc', 'Pd', 'Ps', 'Pe'],
  ...['Pi', 'Pf', 'Po', 'Sm', 'Sc', 'Sk', 'So', 'Zs', 'Zl', 'Zp', 'Cc', 'Cf', 'Co'],
];

const FIRST_SURROGATE = 0xd800;
const LAST_SURROGATE = 0xdfff;
/** The units of JavaScript that the characters before the second plane take, without those. */
const FIRST_PLANE = 0x10000 - (LAST_SURROGATE - FIRST_SURROGATE + 1);

/** Every character in order but the surrogates, which a text cannot have one after another. */
function everyCharacter(): string {
  const parts: string[] = [];
  let codes: number[] = [];
  for (let code = 0; code <= LAST_CODE; code += 1) {
    if (code < FIRST_SURROGATE || code > LAST_SURROGATE) codes.push(code);
    if (codes.length < 4096 && code < LAST_CODE) continue;
    parts.push(String.fromCodePoint(...codes));
    codes = [];
  }
  return parts.join('');
}

/** The character that a unit of that text is of. */
function characterAt(unit: number): number {
  if (unit < FIRST_SURROGATE) return unit;
  if (unit < FIRST_PLANE) return unit + (LAST_SURROGATE - FIRST_SURROGATE + 1);
  return 0x10000 + Math.floor((unit - FIRST_PLANE) / 2);
}

const isClass = (source: string): boolean => {
  try {
    new RegExp(source, 'u');
    return true;
  } catch {
    return false;
  }
};

/**
 * The characters of each of some classes of JavaScript, of which no character is in two. All of
 * them are read in one pass over Unicode. Asking for each name on its own took 45 ms, and an
 * expression can name hundreds of them: 3.6 s in which the server did nothing else (S25-S30
 * review). `rest` is the class of what is in none of them, so that the pass does not stop there.
 */
function readTogether(
  names: readonly string[],
  classOf: (name: string) => string,
  rest: string,
): Map<string, Characters> {
  const known = names.filter((name) => isClass(classOf(name)));
  const found = known.map((): Array<[first: number, last: number]> => []);
  const runs = new RegExp([...known.map(classOf), rest].map((one) => `(${one}+)`).join('|'), 'gu');
  for (const match of everyCharacter().matchAll(runs)) {
    const ranges = found[match.findIndex((group, i) => i > 0 && group !== undefined) - 1];
    if (ranges === undefined) continue;
    const first = characterAt(match.index);
    const last = characterAt(match.index + match[0].length - 1);
    // The surrogates are not in the text, and so in none of its runs.
    if (first < FIRST_SURROGATE && last > LAST_SURROGATE) {
      ranges.push([first, FIRST_SURROGATE - 1], [LAST_SURROGATE + 1, last]);
    } else {
      ranges.push([first, last]);
    }
  }
  return new Map(known.map((name, i) => [name, found[i] ?? []]));
}

function readCategories(): Map<string, Characters> {
  const all = readTogether(CATEGORIES, (name) => `\\p{${name}}`, '\\p{Cn}');
  all.set('Cs', [[FIRST_SURROGATE, LAST_SURROGATE]]);
  // What `C` is for RE2: without the codes that are nothing yet.
  for (const letter of 'LMNPSZC') {
    const those = [...all].filter(([name]) => name.length === 2 && name.startsWith(letter));
    all.set(letter, anyOf(...those.map(([, set]) => set)));
  }
  return all.set('Any', [[0, LAST_CODE]]);
}

let categories: ReadonlyMap<string, Characters> | undefined;
let scripts: ReadonlyMap<string, Characters> | undefined;

/** A category or a script of Unicode, like `Lu` or `Greek`; undefined when RE2 has no such name. */
function readUnicode(name: string): Characters | undefined {
  categories ??= readCategories();
  const category = categories.get(name);
  if (category !== undefined) return category;
  scripts ??= readTogether(SCRIPTS, (script) => `\\p{Script=${script}}`, '\\p{Script=Unknown}');
  return scripts.get(name);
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
