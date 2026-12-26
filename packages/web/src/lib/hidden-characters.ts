/**
 * Characters that are not seen, or that change the order in which the others are read, written out
 * as `‹U+202E›` (S55). Whoever writes a log chooses them: `factura‹U+202E›fdp.exe` would be shown as
 * `facturaexe.pdf`, and a host with a zero-width space after its name as a second host with the
 * same one.
 *
 * It is done once, where what the server says comes in (`api/client.ts`), so every page has it and
 * none can forget it. What goes back to the server has the characters again: a link, a filter or an
 * exception for one of those names is about that name. Somebody can also write `‹U+202E›` as such in
 * a log. Its first mark is written out then (`‹U+2039›U+202E›`), so that it is not taken for the
 * character and what goes back is what there was.
 */

/** Some take no room, and some move what is around them. A tab and a line break are neither. */
const CODES =
  '0-8 b c e-1f 7f-9f ad 34f 61c 115f-1160 17b4-17b5 180b-180e 200b-200f 2028-202e 2060-206f ' +
  '2800 3164 fe00-fe0f feff ffa0 fff9-fffb 1bca0-1bca3 1d173-1d17a e0000-e0fff';
const ONE = `[${CODES.split(' ')
  .map((range) => range.replace(/[0-9a-f]+/g, (code) => `\\u{${code}}`))
  .join('')}]`;
const UNSEEN = new RegExp(ONE, 'gu');
const MARK = '‹';
const TO_WRITE = new RegExp(`${ONE}|${MARK}(?=U\\+)`, 'gu');
/** The same in the JSON of an answer, where the control characters are escaped. */
const IN_JSON = new RegExp(`${ONE}|${MARK}U|\\\\[bf]|\\\\u00[0189]`, 'u');

const JOINERS = '\u200c\u200d';
/** Scripts whose letters change with a joiner between them, and the parts of an emoji. */
const JOINED =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Mongolian}\p{Script=Nko}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Khmer}\p{Script=Myanmar}\p{Extended_Pictographic}\p{Emoji_Modifier}\ufe0f]/u;
const PICTURE = /\p{Extended_Pictographic}/u;
const SELECTOR = /[\ufe00-\ufe0f]/;

/** The character that ends right before `at`. */
const before = (text: string, at: number): string =>
  [...text.slice(Math.max(0, at - 2), at)].at(-1) ?? '';
const after = (text: string, at: number): string => [...text.slice(at, at + 2)].at(0) ?? '';

/** Whether it is there for what the text says, as between the two halves of an emoji. */
function belongs(character: string, at: number, text: string): boolean {
  if (JOINERS.includes(character)) {
    return JOINED.test(before(text, at)) && JOINED.test(after(text, at + 1));
  }
  return SELECTOR.test(character) && PICTURE.test(before(text, at));
}

const written = (character: string): string =>
  `‹U+${(character.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}›`;

const WRITTEN = /‹U\+([0-9A-F]{4,5})›/g;
const LONGEST_WRITTEN = '‹U+E0061›'.length;

/** The text as it was before `showHidden`. */
export const hideAgain = (text: string): string =>
  text.replace(WRITTEN, (all, code: string) => {
    const character = String.fromCodePoint(Number.parseInt(code, 16));
    return character === MARK || character.search(UNSEEN) === 0 ? character : all;
  });

/** The text with every character that is not seen written out. */
export const showHidden = (text: string): string =>
  text.replace(TO_WRITE, (character, at: number) => {
    if (character !== MARK) return belongs(character, at, text) ? character : written(character);
    const looks = text.slice(at, at + LONGEST_WRITTEN);
    return hideAgain(looks) === looks ? character : written(character);
  });

/** The same for the path of a request, whose names are encoded already. */
export const hideAgainInPath = (path: string): string =>
  path.replace(/%E2%80%B9U%2B[0-9A-F]{4,5}%E2%80%BA/g, (one) =>
    encodeURIComponent(hideAgain(decodeURIComponent(one))),
  );

/** Changes every text of a value of JSON, the names of its fields too. */
function eachText(value: unknown, change: (text: string) => string): unknown {
  if (typeof value === 'string') return change(value);
  if (Array.isArray(value)) return value.map((item) => eachText(item, change));
  if (typeof value !== 'object' || value === null) return value;
  return Object.fromEntries(
    Object.entries(value).map(([name, inside]) => [change(name), eachText(inside, change)]),
  );
}

/** Reads JSON that the server wrote. Nearly none of it has anything to write out. */
export function readShown(json: string): unknown {
  const value = JSON.parse(json) as unknown;
  return IN_JSON.test(json) ? eachText(value, showHidden) : value;
}

/** A value for the server, with the characters that the page wrote out. */
export const toSend = (value: unknown): unknown => eachText(value, hideAgain);
