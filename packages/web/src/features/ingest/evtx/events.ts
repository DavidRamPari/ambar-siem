/**
 * The event log of Windows in its own format, `.evtx` (S73): what the Event Viewer saves, and what
 * whoever looks into a machine takes from it. It is read here, in the browser, so the server goes
 * on taking lines of text and nothing else. Each event comes out as a line of the JSON that the
 * parser of Windows reads already (ARCHITECTURE §4.4, the nested shape).
 *
 * Whoever took a machine can write in its logs, so nothing here trusts a length or a place that the
 * file gives. Each event is read on its own: one that leads nowhere is counted, and is not given.
 */
import { BinaryXml, MAX_DEPTH, type Element, type Filled } from './binary-xml';
import { TYPE_NULL, TYPE_XML, readValue, type Json, type Value } from './values';

const FILE_MARK = 'ElfFile\0';
const CHUNK_MARK = 'ElfChnk\0';
const CHUNK_SIZE = 65_536;
/** What is before the first event of a chunk. */
const CHUNK_HEAD = 512;
const EVENT_MARK = 0x00002a2a;
/** What is before the XML of an event: its mark, how long it is, its number and its time. */
const EVENT_HEAD = 24;

/**
 * How much one event can say. A value can be a template with values of its own, and a template can
 * put the same one in many places: with a few of those inside others, a few bytes would be more
 * than there is room for.
 */
const MAX_NODES = 50_000;
const MAX_BYTES = 4 * 1024 * 1024;
/**
 * How much the events of one chunk can say together, in characters. Small events can share one
 * long value, each as many times as an event may, so 64 kB of a file were gigabytes of text. The
 * chunk that said the most in 278 real logs said 153,000 (before-next review, R07).
 */
const MAX_CHUNK_TEXT = 4 * 1024 * 1024;
/**
 * How much the events of one chunk can ask to be read together: nodes, and the bytes of their
 * values by the sixty-fourth. An event can say nothing and still ask for a lot, where the same
 * value goes many times, or goes where nobody reads it, and a chunk has room for a thousand of
 * those: a log of 70 kB with forty of them kept a tab busy for a minute and a half, in one step.
 * The chunk that asked for the most in 1,549 real logs, 2.9 million events, asked for 19,500, and
 * the event that asked for the most for 2,100 (review of 0.4.4, R05).
 */
const MAX_CHUNK_WORK = 2_000_000;
/** A byte of a value is read some sixty times faster than a node is, and counts for that much. */
const BYTES_UNIT = 64;
/**
 * How much one event can say with what is not a value: the texts that its templates have of their
 * own and the names of its elements, in characters. A template is read once and is there each time
 * that something uses it, and so is a name, so what they say was counted by nothing: three
 * templates, one inside another, said a text of 20,000 characters four thousand times for each
 * event of ninety bytes. Writing that is more than a text can hold, and a log of 70 kB with 140 of
 * them kept a tab busy for a minute, in one step (after-0.4.4 review, R02). An event that says
 * more than its whole chunk may is never given, so that is the bound.
 */
const MAX_SAID = MAX_CHUNK_TEXT;
/** As many events as fit in a chunk, each with a byte after what is before its XML. */
const MAX_EVENTS = Math.floor((CHUNK_SIZE - CHUNK_HEAD) / (EVENT_HEAD + 1));

/** A line that is of no event. The server refuses it, says so and counts it. */
const UNREADABLE = 'null';

const startsWith = (bytes: Uint8Array, mark: string) =>
  [...mark].every((letter, index) => bytes[index] === letter.charCodeAt(0));

export const isEvtx = async (file: Blob): Promise<boolean> =>
  startsWith(new Uint8Array(await file.slice(0, FILE_MARK.length).arrayBuffer()), FILE_MARK);

interface Named {
  name: string;
  json: Json;
}
/** The elements that some nodes have, and the texts that are not inside of any. */
interface Content {
  elements: Named[];
  texts: Json[];
}

/** One value as it is, and several as the text that they make together. */
function together(texts: readonly Json[]): Json | undefined {
  return texts.length < 2
    ? texts[0]
    : texts.map((text) => (typeof text === 'string' ? text : JSON.stringify(text))).join('');
}

/** What there is of an event in its chunk, as JSON. */
class EventReader {
  readonly #view: DataView;
  readonly #xml: BinaryXml;
  #nodes = 0;
  #bytes = 0;
  #said = 0;

  constructor(view: DataView) {
    this.#view = view;
    this.#xml = new BinaryXml(view);
  }

  /** What the last event asked to be read, whether it was given or not. */
  get work(): number {
    const read = this.#nodes + (MAX_NODES - this.#xml.left);
    return read + (this.#bytes + this.#said) / BYTES_UNIT;
  }

  /** A text of a template or a name, which the event says as many times as it is there. */
  #say(text: string): string {
    this.#said += text.length;
    if (this.#said > MAX_SAID) throw new RangeError('too much');
    return text;
  }

  lineAt(at: number): string {
    this.#nodes = 0;
    this.#bytes = 0;
    this.#said = 0;
    // What it asks for before anything is a node counts as nodes do.
    this.#xml.left = MAX_NODES;
    try {
      const [event] = this.#contentOf(this.#xml.fragmentAt(at), 0).elements;
      return event === undefined ? UNREADABLE : JSON.stringify({ [event.name]: event.json });
    } catch {
      return UNREADABLE;
    }
  }

  #contentOf({ nodes, values }: Filled, depth: number): Content {
    const content: Content = { elements: [], texts: [] };
    for (const node of nodes) {
      this.#nodes += 1;
      if (depth > MAX_DEPTH || this.#nodes > MAX_NODES) throw new RangeError('too much');
      if ('text' in node) {
        content.texts.push(this.#say(node.text));
      } else if ('name' in node) {
        content.elements.push(this.#elementOf(node, values, depth + 1));
      } else {
        const value = values[node.value];
        if (value === undefined || value.type === TYPE_NULL) continue;
        this.#bytes += value.size;
        if (this.#bytes > MAX_BYTES) throw new RangeError('too much');
        if (value.type === TYPE_XML) {
          if (value.size === 0) continue;
          const inside = this.#contentOf(this.#xml.fragmentAt(value.at), depth + 1);
          content.elements.push(...inside.elements);
          content.texts.push(...inside.texts);
        } else {
          content.texts.push(readValue(this.#view, value));
        }
      }
    }
    return content;
  }

  #elementOf(element: Element, values: readonly Value[], depth: number): Named {
    let name = this.#say(element.name);
    const attributes: Record<string, Json> = {};
    for (const { name: attribute, parts } of element.attributes) {
      const said = together(this.#contentOf({ nodes: parts, values }, depth).texts);
      if (said === undefined || attribute === 'xmlns') continue;
      // `<Data Name="Image">` is what the event calls `Image`.
      if (name === 'Data' && attribute === 'Name' && typeof said === 'string') name = said;
      else attributes[this.#say(attribute)] = said;
    }
    const hasAttributes = Object.keys(attributes).length > 0;
    const { elements, texts } = this.#contentOf({ nodes: element.children, values }, depth);
    const text = together(texts);
    if (elements.length === 0 && !hasAttributes) return { name, json: text ?? null };
    const json = new Map<string, Json>();
    if (hasAttributes) json.set('#attributes', attributes);
    for (const child of elements) {
      const before = json.get(child.name);
      // Those that have the same name are a list.
      if (before === undefined) json.set(child.name, child.json);
      else if (Array.isArray(before)) before.push(child.json);
      else json.set(child.name, [before, child.json]);
    }
    if (elements.length === 0 && text !== undefined) json.set('#text', text);
    return { name, json: Object.fromEntries(json) };
  }
}

/** What Windows writes where the number of an event goes, in a chunk that has none. */
const NO_EVENT = 0xffff_ffff_ffff_ffffn;

/**
 * How many events a chunk says that it has, by the numbers of the first and of the last. One that
 * Windows has not used says neither, and has none: most of the logs of a machine are empty, and
 * each of them was told as a log with an event that could not be read (review of 0.4.4, R01).
 */
function eventsSaid(view: DataView): number {
  const [first, last] = [view.getBigUint64(24, true), view.getBigUint64(32, true)];
  if (first === NO_EVENT || last === NO_EVENT) return 0;
  const said = last - first + 1n;
  return said > 0n && said <= BigInt(MAX_EVENTS) ? Number(said) : 0;
}

/**
 * The events of a chunk, each one in a line. One that the chunk says it has and that is not
 * reached is a line too, as one that cannot be read: an event whose length is not true took the
 * rest of its chunk with it, or the ones after it that somebody wanted out of sight, and nothing
 * said that they were there (before-next review, R08).
 */
function* linesOf(chunk: Uint8Array): Generator<string> {
  const view = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  const events = new EventReader(view);
  // Where what is free begins: past it there may be events of before, half written over.
  const free = view.getUint32(48, true);
  const end = free > CHUNK_HEAD && free < view.byteLength ? free : view.byteLength;
  let given = 0;
  let text = 0;
  let work = 0;
  let at = CHUNK_HEAD;
  while (at + EVENT_HEAD < end && view.getUint32(at, true) === EVENT_MARK) {
    const size = view.getUint32(at + 4, true);
    if (size <= EVENT_HEAD || at + size > end) break;
    // With all that a chunk can say said, or asked for, the rest of its events are not read.
    const spent = text > MAX_CHUNK_TEXT || work > MAX_CHUNK_WORK;
    const line = spent ? UNREADABLE : events.lineAt(at + EVENT_HEAD);
    if (!spent) work += events.work;
    text += line.length;
    yield text > MAX_CHUNK_TEXT ? UNREADABLE : line;
    given += 1;
    at += size;
  }
  for (const said = eventsSaid(view); given < said; given += 1) yield UNREADABLE;
}

/** Where the chunks are, the one with the oldest events first. */
async function chunksOf(file: Blob): Promise<number[]> {
  const head = new DataView(await file.slice(0, 128).arrayBuffer());
  // Where the chunks begin is said in bytes 40 and 41. A file that was cut before them has none.
  if (head.byteLength < 42) return [];
  const chunks: { at: number; first: bigint }[] = [];
  for (let at = head.getUint16(40, true); at + CHUNK_HEAD < file.size; at += CHUNK_SIZE) {
    const start = new DataView(await file.slice(at, at + CHUNK_HEAD + 4).arrayBuffer());
    // One whose mark was written over still has its events, and the first of them says so.
    const hasEvents =
      start.byteLength === CHUNK_HEAD + 4 && start.getUint32(CHUNK_HEAD, true) === EVENT_MARK;
    if (!startsWith(new Uint8Array(start.buffer), CHUNK_MARK) && !hasEvents) continue;
    // The number of its first event. A log that is full goes on from its beginning.
    chunks.push({ at, first: start.getBigUint64(24, true) });
  }
  return chunks
    .sort((a, b) => (a.first === b.first ? a.at - b.at : a.first < b.first ? -1 : 1))
    .map(({ at }) => at);
}

/** Its events in lines, a chunk at a time, and how much of the file there is up to there. */
export async function* eventsOf(file: Blob): AsyncGenerator<{ lines: string; read: number }> {
  const chunks = await chunksOf(file);
  for (const [n, at] of chunks.entries()) {
    const chunk = new Uint8Array(await file.slice(at, at + CHUNK_SIZE).arrayBuffer());
    const lines = [...linesOf(chunk)].map((line) => `${line}\n`).join('');
    yield { lines, read: (n + 1) / chunks.length };
  }
}
