/**
 * The XML of the events of Windows as it is in an `.evtx`, in binary (S73). In each chunk the name
 * of an element is written once, and an event is mostly a template, which is written once too,
 * with the values of that event. Microsoft never described it. This follows what Joachim Metz
 * found out and wrote for libevtx.
 */
import { TYPE_STRING, textAt, type Value } from './values';

/** What a text says, or which of the values of the event goes there. */
export type Part = { text: string } | { value: number };
export interface Element {
  name: string;
  attributes: { name: string; parts: Part[] }[];
  children: Node[];
}
export type Node = Element | Part;

/** Some nodes with the values that go in them. */
export interface Filled {
  nodes: readonly Node[];
  values: readonly Value[];
}

/** Windows goes to three. It is as deep as anything here follows a file. */
export const MAX_DEPTH = 32;

const Token = {
  OpenStart: 0x01,
  CloseEmpty: 0x03,
  EndElement: 0x04,
  Value: 0x05,
  Attribute: 0x06,
  Cdata: 0x07,
  CharacterReference: 0x08,
  EntityReference: 0x09,
  InstructionName: 0x0a,
  InstructionText: 0x0b,
  Template: 0x0c,
  Substitution: 0x0d,
  OptionalSubstitution: 0x0e,
  Fragment: 0x0f,
} as const;
/** In a token, that an element has attributes or that there is more of the same. */
const MORE = 0x40;

/** Before the elements of a template: where the next one is, its GUID and how long it is. */
const TEMPLATE_HEAD = 24;

const ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
};

/** A text is read some sixty times faster than an element is, and counts for that much. */
const TEXT_UNIT = 64;

/** Reads one chunk. Every place that the file gives is counted from the beginning of it. */
export class BinaryXml {
  readonly #view: DataView;
  readonly #names = new Map<number, string>();
  readonly #templates = new Map<number, Node[]>();
  #at = 0;
  /**
   * How much more may be read before it is too much, which whoever reads an event says. The file
   * says how many values a template has, where each name is and how long it is, and nothing of
   * that is as long as the file: an event of forty bytes asked to read sixteen thousand values
   * eight thousand times (review of 0.4.4, R05).
   */
  left = Infinity;

  constructor(view: DataView) {
    this.#view = view;
  }

  #spend(units: number): void {
    this.left -= units;
    if (this.left < 0) throw new RangeError('too much');
  }

  /**
   * An event, or a value that is XML. Most events are a template with its values. The ones that a
   * Windows gathers from other machines (Forwarded Events) are there whole, without one (S84).
   */
  fragmentAt(at: number): Filled {
    this.#at = at;
    if (this.#next() === Token.Fragment) this.#at += 4;
    return this.#next() === Token.Template
      ? this.#template()
      : { nodes: this.#elements(false), values: [] };
  }

  #u8(): number {
    return this.#view.getUint8(this.#at++);
  }
  #u16(): number {
    this.#at += 2;
    return this.#view.getUint16(this.#at - 2, true);
  }
  #u32(): number {
    this.#at += 4;
    return this.#view.getUint32(this.#at - 4, true);
  }
  #next(): number {
    return this.#view.getUint8(this.#at) & ~MORE;
  }

  /** A text that says before it how many characters it has. */
  #text(): string {
    const size = 2 * this.#u16();
    this.#spend(size / TEXT_UNIT);
    this.#at += size;
    return textAt(this.#view, this.#at - size, size);
  }

  /** Where a name is. The first one to use it has it right there. */
  #name(): string {
    const place = this.#u32();
    // Before it there are the place of another one and a sum, and after it a character for its end.
    const size = 2 * this.#view.getUint16(place + 6, true);
    let name = this.#names.get(place);
    if (name === undefined) {
      this.#spend(size / TEXT_UNIT);
      name = textAt(this.#view, place + 8, size);
      this.#names.set(place, name);
    }
    if (place === this.#at) this.#at += 8 + size + 2;
    return name;
  }

  #template(): Filled {
    // The token, a byte that is always the same and the number of the template.
    this.#at += 6;
    const place = this.#u32();
    if (place === this.#at) this.#at += TEMPLATE_HEAD + this.#view.getUint32(place + 20, true);
    let at = this.#at;
    let nodes = this.#templates.get(place);
    if (nodes === undefined) {
      this.#at = place + TEMPLATE_HEAD;
      if (this.#next() === Token.Fragment) this.#at += 4;
      nodes = this.#elements(true);
      this.#templates.set(place, nodes);
    }
    const count = this.#view.getUint32(at, true);
    this.#spend(count);
    at += 4;
    // The size and the type of each one, and then all of them one after another.
    let valueAt = at + 4 * count;
    const values: Value[] = [];
    for (let n = 0; n < count; n += 1, at += 4) {
      const size = this.#view.getUint16(at, true);
      values.push({ type: this.#view.getUint8(at + 2), at: valueAt, size });
      valueAt += size;
    }
    return { nodes, values };
  }

  /** `inTemplate`: the elements of a template say what they depend on, and no others do. */
  #elements(inTemplate: boolean): Node[] {
    const nodes: Node[] = [];
    while (this.#next() === Token.OpenStart) nodes.push(this.#element(inTemplate, 0));
    return nodes;
  }

  #element(inTemplate: boolean, depth: number): Element {
    if (depth > MAX_DEPTH) throw new RangeError('too deep');
    this.#spend(1);
    const hasAttributes = (this.#u8() & MORE) !== 0;
    // What it depends on, and how long it is.
    this.#at += inTemplate ? 6 : 4;
    const element: Element = { name: this.#name(), attributes: [], children: [] };
    if (hasAttributes) {
      this.#at += 4;
      while (this.#next() === Token.Attribute) {
        this.#at += 1;
        element.attributes.push({ name: this.#name(), parts: this.#parts() });
      }
    }
    if (this.#u8() === Token.CloseEmpty) return element;
    for (;;) {
      element.children.push(...this.#parts());
      if (this.#next() !== Token.OpenStart) break;
      element.children.push(this.#element(inTemplate, depth + 1));
    }
    if (this.#u8() !== Token.EndElement) throw new RangeError('no end of an element');
    return element;
  }

  /** The texts and the values that come one after another. */
  #parts(): Part[] {
    const parts: Part[] = [];
    for (;;) {
      const part = this.#part();
      if (part === undefined) return parts;
      if (part !== null) parts.push(part);
    }
  }

  /** Null for what says nothing of the event, and undefined for what is no part. */
  #part(): Part | null | undefined {
    const token = this.#next();
    this.#spend(1);
    this.#at += 1;
    switch (token) {
      case Token.Value:
        if (this.#u8() !== TYPE_STRING) throw new RangeError('not a text');
        return { text: this.#text() };
      case Token.Cdata:
        return { text: this.#text() };
      case Token.CharacterReference:
        return { text: String.fromCharCode(this.#u16()) };
      case Token.EntityReference: {
        const name = this.#name();
        return { text: ENTITIES[name] ?? `&${name};` };
      }
      case Token.InstructionName:
        this.#name();
        return null;
      case Token.InstructionText:
        this.#text();
        return null;
      case Token.Substitution:
      case Token.OptionalSubstitution: {
        const value = this.#u16();
        // Its type, which the value has too.
        this.#at += 1;
        return { value };
      }
      default:
        this.#at -= 1;
        return undefined;
    }
  }
}
