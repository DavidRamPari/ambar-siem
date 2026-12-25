/**
 * Labels in the place of names (S37): what an AI is told of a case says HOST-1 and USER-2, and
 * what it writes gets the names back here. So a service of somebody else never knows how the
 * machines, the accounts or the people of the organization are called.
 */
import ipaddr from 'ipaddr.js';

export type LabelKind = 'HOST' | 'USER' | 'IP' | 'PERSON';

export interface Labels {
  /** The label of a name, the same one each time that it is asked for. */
  of(kind: LabelKind, name: string): string;
  /** What somebody wrote, with the label of each name that is in it. */
  hide(text: string): string;
  /** What the AI wrote, with the names in the place of their labels. */
  show(text: string): string;
  /** How many names have one. */
  count(): number;
}

/** In lower case, letter by letter, so that each one stays where it was. */
function folded(text: string): string {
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

type Piece = string | { label: string };

function replaceName(text: string, name: string, label: string): Piece[] {
  const lower = folded(text);
  const wanted = folded(name);
  const pieces: Piece[] = [];
  let rest = 0;
  for (let at = lower.indexOf(wanted); at !== -1; at = lower.indexOf(wanted, at + 1)) {
    if (at < rest) continue;
    const end = at + wanted.length;
    // Part of a longer word is not the name: `web` in `website`.
    if (at > 0 && inName(text.charAt(at - 1)) && inName(text.charAt(at))) continue;
    if (inName(text.charAt(end)) && inName(text.charAt(end - 1))) continue;
    const start = Math.max(wholeStart(text, at), rest);
    pieces.push(text.slice(rest, start), { label });
    rest = wholeEnd(text, end);
  }
  pieces.push(text.slice(rest));
  return pieces;
}

/** A label as an AI may write it: in lower case, or with another kind of hyphen. */
const LABEL = /\b(HOST|USER|IP|PERSON)[-\u2010-\u2015]([1-9]\d{0,3})\b/giu;

export function createLabels(): Labels {
  const byKey = new Map<string, { kind: LabelKind; name: string; label: string }>();
  const byLabel = new Map<string, string>();
  const next: Record<LabelKind, number> = { HOST: 1, USER: 1, IP: 1, PERSON: 1 };

  function of(kind: LabelKind, name: string): string {
    const key = `${kind} ${name.toLowerCase()}`;
    const known = byKey.get(key);
    if (known !== undefined) return known.label;
    const label = `${kind}-${next[kind]}`;
    next[kind] += 1;
    byKey.set(key, { kind, name, label });
    byLabel.set(label, name);
    return label;
  }

  return {
    of,
    hide(text) {
      // Addresses that no alert names, of the network and of mail, are somebody's all the same.
      for (const word of text.split(/[\s"'<>()[\]{},;=|]+/)) {
        const bare = word.replace(/[.:!?]+$/, '');
        if (ipaddr.isValid(bare) && /[.:]/.test(bare)) of('IP', bare);
        else if (/^[^@]+@[^@]+$/.test(bare)) of('USER', bare);
      }
      // The longest first: `web-01.corp` before `web-01`.
      const names = [...byKey.values()].toSorted((a, b) => b.name.length - a.name.length);
      let pieces: Piece[] = [text];
      for (const { name, label } of names) {
        pieces = pieces.flatMap((piece) =>
          typeof piece === 'string' ? replaceName(piece, name, label) : [piece],
        );
      }
      return pieces.map((piece) => (typeof piece === 'string' ? piece : piece.label)).join('');
    },
    show: (text) =>
      text.replace(
        LABEL,
        (written, kind: string, number: string) =>
          byLabel.get(`${kind.toUpperCase()}-${number}`) ?? written,
      ),
    count: () => byLabel.size,
  };
}
