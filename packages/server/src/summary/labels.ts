/**
 * Labels in the place of names (S37): what an AI is told of a case says HOST-1 and USER-2, and
 * what it writes gets the names back here. So a service of somebody else never knows how the
 * machines, the accounts or the people of the organization are called.
 */
import ipaddr from 'ipaddr.js';

export type LabelKind = 'HOST' | 'USER' | 'IP' | 'PERSON';

export interface Labels {
  /** A name that has to be hidden wherever it is written. It gets a label when it is told. */
  know(kind: LabelKind, name: string): void;
  /** The label of a name, the same one each time that it is asked for. */
  of(kind: LabelKind, name: string): string;
  /** What somebody wrote, as it is seen and in one line, with the label of each name in it. */
  hide(text: string): string;
  /** What the AI wrote, with the names in the place of their labels. */
  show(text: string): string;
  /** How many names were told as a label. */
  count(): number;
  /** The words of all that went through `hide`, and how many of them are a label now. */
  inWritten(): { words: number; labels: number };
}

const NOT_SEEN = /[\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Default_Ignorable_Code_Point}]/gu;
const BREAKS = /[\s\p{Cc}\p{Zl}\p{Zp}]+/gu;

/**
 * A text as somebody sees it: each letter written in one way, in one line, and without the
 * letters that no page shows. With those a name would not be found, and an order for the AI
 * would leave without whoever reads what is sent having seen it.
 */
export const seen = (text: string): string =>
  text.normalize('NFC').replace(NOT_SEEN, '').replace(BREAKS, ' ').trim();

/** Letters whose lower case is two, or depends on the ones beside them, and halves of a pair. */
const FOLDS_APART = /[İΣ\ud800-\udfff]/;

/** In lower case, letter by letter, so that each one stays where it was. */
function folded(text: string): string {
  // For any other letter the whole text at once says the same, and takes a tenth of the time:
  // whoever tries to sign in chooses how many names there are, and how long.
  if (!FOLDS_APART.test(text)) {
    const lower = text.toLowerCase();
    if (lower.length === text.length) return lower;
  }
  let result = '';
  for (let i = 0; i < text.length; i += 1) {
    const letter = text.charAt(i);
    const lower = letter.toLowerCase();
    result += lower.length === 1 ? lower : letter;
  }
  return result;
}

const inName = (letter: string) => /[\p{L}\p{N}_]/u.test(letter);
/** What a name goes on with: the rest of a domain, or of an address of mail. */
const inDomain = (letter: string) => /[A-Za-z0-9.-]/.test(letter);

/** Where a name ends that is known until `end`: `web-01` in `web-01.corp.example.com`. */
function wholeEnd(text: string, end: number): number {
  const next = text.charAt(end);
  if (!(next === '.' || next === '@') || !/[A-Za-z0-9]/.test(text.charAt(end + 1))) return end;
  let last = end + 1;
  while (last < text.length && inDomain(text.charAt(last))) last += 1;
  // The point that ends a sentence is not of the name.
  while (/[.-]/.test(text.charAt(last - 1))) last -= 1;
  return last;
}

/** Where a name begins that is known from `start`: `maria` in `CORP\maria`. */
function wholeStart(text: string, start: number): number {
  if (text.charAt(start - 1) !== '\\') return start;
  let first = start - 1;
  while (first > 0 && inDomain(text.charAt(first - 1))) first -= 1;
  return first === start - 1 ? start : first;
}

interface Name {
  kind: LabelKind;
  name: string;
}

/** Where a name is in a text. */
interface Place {
  start: number;
  end: number;
  name: Name;
}

const SAYS_WHO = /[\p{L}\p{N}].*[\p{L}\p{N}]/su;

/**
 * How a name is written without the domain that it is known with: `web-01` of
 * `web-01.corp.example.com`, and `maria` of `CORP\maria` and of `maria@corp.example.com`.
 */
function shortOf(kind: LabelKind, letters: string): string | undefined {
  if (kind === 'HOST') {
    const dot = letters.indexOf('.');
    // An address has no domain, and a number alone says of nobody who they are.
    if (dot <= 0 || ipaddr.isValid(letters)) return undefined;
    const short = letters.slice(0, dot);
    return /\p{L}/u.test(short) ? short : undefined;
  }
  if (kind !== 'USER') return undefined;
  const slash = letters.lastIndexOf('\\');
  if (slash !== -1) return letters.slice(slash + 1);
  const at = letters.indexOf('@');
  return at > 0 ? letters.slice(0, at) : undefined;
}

const OCTET = String.raw`(?:25[0-5]|2[0-4]\d|1?\d?\d)`;
/**
 * An address of the network where it is written: alone, with a port or a mask, in a link or
 * between marks. Four numbers and no fewer, so that `1.5 hours` and `nginx 1.24.0` stay.
 */
const V4 = new RegExp(
  String.raw`(?<![\p{L}\p{N}_.])${OCTET}(?:\.${OCTET}){3}(?![\p{L}\p{N}_]|\.\d)`,
  'gu',
);
/** What can be an address with colons; `ipaddr` says whether it is one. */
const V6 =
  /(?<![\p{L}\p{N}_:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?(?![\p{L}\p{N}_:])/gu;

function v6Of(written: string): string | undefined {
  // The colon that ends a sentence is not of the address.
  return [written, written.replace(/:$/, '')].find(
    (one) => /[0-9A-Fa-f]/.test(one) && ipaddr.IPv6.isValid(one),
  );
}

/** With how many letters a name is looked for before it is compared whole. */
const FIRST_LETTERS = 3;

/**
 * The names to look for. A case can have tens of thousands of them, chosen by whoever tries to
 * sign in, so a text is gone through once and not once for each name.
 */
class Names {
  private readonly byLetters = new Map<string, Name>();
  /** By how they are written without their domain; a name that is known as it is goes first. */
  private readonly byShort = new Map<string, Name>();
  /** By their first letters, how long the names are that begin so. */
  private readonly lengths = new Map<string, Set<number>>();

  /**
   * `short` is for what a case knows. A mail that somebody wrote has none: `info` would be
   * hidden all over a text for an `info@example.com` in it.
   */
  add(name: Name, short = true): void {
    const letters = folded(seen(name.name));
    // One letter or a hyphen says of nobody who they are, and would be hidden all over a text.
    if (letters === '' || (name.kind !== 'IP' && !SAYS_WHO.test(letters))) return;
    if (this.byLetters.has(letters)) return;
    this.byLetters.set(letters, name);
    this.lookFor(letters);
    const without = short ? shortOf(name.kind, letters) : undefined;
    if (without === undefined || !SAYS_WHO.test(without) || this.byShort.has(without)) return;
    this.byShort.set(without, name);
    this.lookFor(without);
  }

  private lookFor(letters: string): void {
    const first = letters.slice(0, FIRST_LETTERS);
    const known = this.lengths.get(first);
    if (known === undefined) this.lengths.set(first, new Set([letters.length]));
    else known.add(letters.length);
  }

  /** Every name that is in a text, also inside of another one. The longest go first. */
  in(text: string): Place[] {
    const lower = folded(text);
    const places: Place[] = [];
    for (let start = 0; start < lower.length; start += 1) {
      // Part of a longer word is not the name: `web` in `website`.
      if (start > 0 && inName(text.charAt(start - 1)) && inName(text.charAt(start))) continue;
      const most = Math.min(FIRST_LETTERS, lower.length - start);
      for (let first = 1; first <= most; first += 1) {
        for (const length of this.lengths.get(lower.slice(start, start + first)) ?? []) {
          const end = start + length;
          if (end > lower.length) continue;
          if (inName(text.charAt(end)) && inName(text.charAt(end - 1))) continue;
          const letters = lower.slice(start, end);
          const name = this.byLetters.get(letters) ?? this.byShort.get(letters);
          if (name !== undefined) places.push({ start, end, name });
        }
      }
    }
    return places.sort((a, b) => b.end - b.start - (a.end - a.start) || a.start - b.start);
  }
}

/** A label as an AI may write it: in lower case, or with another kind of hyphen. */
const LABEL = /\b(HOST|USER|IP|PERSON)[-\u2010-\u2015]([1-9]\d{0,5})\b/giu;

export function createLabels(): Labels {
  const names = new Names();
  const byName = new Map<string, string>();
  const byLabel = new Map<string, string>();
  const next: Record<LabelKind, number> = { HOST: 1, USER: 1, IP: 1, PERSON: 1 };
  const inWritten = { words: 0, labels: 0 };

  const know = (kind: LabelKind, name: string) => names.add({ kind, name });

  function of(kind: LabelKind, name: string): string {
    const key = `${kind} ${name.toLowerCase()}`;
    const known = byName.get(key);
    if (known !== undefined) return known;
    const label = `${kind}-${next[kind]}`;
    next[kind] += 1;
    byName.set(key, label);
    byLabel.set(label, name);
    know(kind, name);
    return label;
  }

  return {
    know,
    of,
    hide(written) {
      const text = seen(written);
      // Addresses that no alert names, of the network and of mail, are somebody's all the same.
      for (const [address] of text.matchAll(V4)) names.add({ kind: 'IP', name: address });
      for (const [run] of text.matchAll(V6)) {
        const address = v6Of(run);
        if (address !== undefined) names.add({ kind: 'IP', name: address });
      }
      for (const word of text.split(/[\s"'<>()[\]{},;=|]+/)) {
        const bare = word.replace(/(?<![.:!?])[.:!?]+$/, '');
        if (/^[^@]+@[^@]+$/.test(bare)) names.add({ kind: 'USER', name: bare }, false);
      }
      const places: Place[] = [];
      for (const { start, end, name } of names.in(text)) {
        const i = places.findLastIndex((one) => one.start < end) + 1;
        const from = places[i - 1]?.end ?? 0;
        // It is inside of a longer one: `web-01` in `web-01.corp`.
        if (from > start) continue;
        const free = text.slice(from, places[i]?.start);
        places.splice(i, 0, {
          start: from + wholeStart(free, start - from),
          end: from + wholeEnd(free, end - from),
          name,
        });
      }
      let hidden = '';
      let rest = 0;
      for (const { start, end, name } of places) {
        hidden += text.slice(rest, start) + of(name.kind, name.name);
        rest = end;
      }
      hidden += text.slice(rest);
      inWritten.labels += places.length;
      inWritten.words += hidden.split(' ').filter((word) => word !== '').length;
      return hidden;
    },
    show: (text) =>
      text.replace(
        LABEL,
        (written, kind: string, number: string) =>
          byLabel.get(`${kind.toUpperCase()}-${number}`) ?? written,
      ),
    count: () => byLabel.size,
    inWritten: () => ({ ...inWritten }),
  };
}
