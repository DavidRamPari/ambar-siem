// @vitest-environment node
/** The event log of Windows in its own format (S73): what Windows wrote, and what nobody would. */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it, vi } from 'vitest';
import { eventsOf, isEvtx } from '../src/features/ingest/evtx/events';

const REGRESSION = join(import.meta.dirname, '../../../rules/sigma/regression');
const read = (name: string) =>
  new Uint8Array(gunzipSync(readFileSync(join(import.meta.dirname, 'evtx', `${name}.evtx.gz`))));

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };
type Data = Record<string, Json>;
interface Event {
  System: Data;
  EventData?: Data;
  UserData?: Record<string, Data>;
}

async function linesOf(bytes: Uint8Array<ArrayBuffer>): Promise<string[]> {
  let lines = '';
  for await (const part of eventsOf(new Blob([bytes]))) lines += part.lines;
  return lines.split('\n').slice(0, -1);
}
const eventsIn = async (bytes: Uint8Array<ArrayBuffer>): Promise<Event[]> =>
  (await linesOf(bytes)).map((line) => (JSON.parse(line) as { Event: Event }).Event);

/** What the other program wrote of the same file: one object after another. */
function saidByOther(folder: string): Event[] {
  const path = join(REGRESSION, folder);
  const file = readdirSync(path).find((name) => name.endsWith('.json')) ?? '';
  return readFileSync(join(path, file), 'utf8')
    .split(/^\}\s*$/m)
    .filter((text) => text.trim() !== '')
    .map((text) => (JSON.parse(`${text}}`) as { Event: Event }).Event);
}

/** `[{ '#attributes': { Name: 'AppName' }, '#text': 'x' }]`, as some programs write the data. */
function byName(data: Data): Data {
  if (!Array.isArray(data.Data)) return data;
  return Object.fromEntries(
    (data.Data as Data[]).map((one) => [
      (one['#attributes'] as { Name?: string } | undefined)?.Name ?? '',
      one['#text'] ?? null,
    ]),
  );
}
/**
 * That program cuts the spaces at the ends, writes every line break the same, makes numbers of
 * texts and has no braces in a GUID.
 */
const alike = (value: Json) =>
  (typeof value === 'object' ? JSON.stringify(value ?? '') : String(value))
    .replace(/^""$/, '')
    .trim()
    .replaceAll('\r\n', '\n')
    .replace(/^\{(.*)\}$/, '$1')
    .replace(/(\.\d{6})\d*Z$/, '$1Z')
    .toLowerCase();
function flat(data: Data | undefined): Record<string, string> {
  return Object.fromEntries(
    Object.entries(byName(data ?? {}))
      .filter(([name]) => name !== '#attributes')
      .map(([name, value]) => [name, alike(value)]),
  );
}
const attributeOf = (data: Data, element: string, name: string) =>
  alike(((data[element] as Data | undefined)?.['#attributes'] as Data | undefined)?.[name] ?? null);

describe('an .evtx that Windows wrote', () => {
  it.each([
    ['security', 'windows/builtin/security/win_security_explicit_credential_local_logon'],
    ['sysmon', 'windows/process_creation/proc_creation_win_findstr_security_keyword_lookup'],
    ['powershell', 'windows/powershell/powershell_script/posh_ps_hktl_rubeus'],
    ['wmi', 'windows/builtin/wmi/win_wmi_activity_nteventlogfile_cleareventlog'],
    [
      'application',
      'emerging-threats/2024/Exploits/CVE-2024-49113/win_application_error_exploit_cve_2024_49113_ldap_nightmare',
    ],
  ])('says what another program read of %s', async (name, folder) => {
    const events = await eventsIn(read(name));
    const other = saidByOther(folder);
    expect(events).toHaveLength(other.length);
    for (const [n, event] of events.entries()) {
      const said = other[n] as Event;
      expect(flat(event.EventData)).toEqual(flat(said.EventData));
      expect(Object.values(event.UserData ?? {}).map(flat)).toEqual(
        Object.values(said.UserData ?? {}).map(flat),
      );
      for (const field of ['Channel', 'Computer', 'EventRecordID', 'Keywords', 'Level']) {
        expect(alike(event.System[field] ?? null), field).toBe(alike(said.System[field] ?? null));
      }
      for (const [element, attribute] of [
        ['TimeCreated', 'SystemTime'],
        ['Provider', 'Name'],
        ['Security', 'UserID'],
      ] as const) {
        // It leaves some out.
        if (said.System[element] === undefined) continue;
        expect(attributeOf(event.System, element, attribute), element).toBe(
          attributeOf(said.System, element, attribute),
        );
      }
    }
  });

  it('writes each value as Windows does, and the rules', async () => {
    const [logon] = await eventsIn(read('security'));
    expect(logon?.System).toMatchObject({
      Provider: {
        '#attributes': {
          Name: 'Microsoft-Windows-Security-Auditing',
          Guid: '{54849625-5478-4994-A5BA-3E3B0328C30D}',
        },
      },
      EventID: 4648,
      Channel: 'Security',
      Keywords: '0x8020000000000000',
    });
    expect(logon?.EventData?.SubjectLogonId).toMatch(/^0x[0-9a-f]+$/);
    expect(logon?.EventData?.SubjectUserSid).toMatch(/^S-1-5-/);
    const [start] = await eventsIn(read('sysmon'));
    expect(start?.EventData?.ProcessGuid).toMatch(
      /^\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}$/,
    );
    // The names of the spaces say nothing of the event.
    expect(JSON.stringify(start)).not.toContain('xmlns');
  });

  // S84. Whoever gathers the events of several machines in one has them in Forwarded Events, and of
  // that log not one was read: each event is there whole, and not as the values of a template.
  it('reads the events that a Windows gathered from eleven others', async () => {
    const events = await eventsIn(read('forwarded'));
    expect(events).toHaveLength(11);
    expect(new Set(events.map(({ System }) => System.Computer)).size).toBe(11);
    // What another program reads in that file of the first one. A value has no type there.
    expect(events[0]).toEqual({
      System: {
        Provider: {
          '#attributes': {
            Name: 'Microsoft-Windows-TerminalServices-RemoteConnectionManager',
            Guid: '{C76BAA63-AE81-421C-B425-340B4B24157F}',
          },
        },
        EventID: '1149',
        Version: '0',
        Level: '4',
        Task: '0',
        Opcode: '0',
        Keywords: '0x1000000000000000',
        TimeCreated: { '#attributes': { SystemTime: '2021-12-16T10:25:32.351835800Z' } },
        EventRecordID: '6433',
        Correlation: { '#attributes': { ActivityID: '{F4208CEC-4DF9-4D54-882A-4C115ABC0000}' } },
        Execution: { '#attributes': { ProcessID: '952', ThreadID: '5672' } },
        Channel: 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
        Computer: 'rootdc1.offsec.lan',
        Security: { '#attributes': { UserID: 'S-1-5-20' } },
      },
      UserData: { EventXML: { Param1: 'admmig', Param2: null, Param3: '10.23.123.11' } },
    });
  });

  it('is known by its first bytes', async () => {
    expect(await isEvtx(new Blob([read('wmi')]))).toBe(true);
    expect(await isEvtx(new Blob(['ElfFile is what they begin with']))).toBe(false);
    expect(await isEvtx(new Blob([]))).toBe(false);
  });

  // Review of version 0.4.4, R01. Most of the logs of a Windows have nothing in them, and each of
  // them said that it had one event that could not be read.
  it('gives no line for a log that has no events', async () => {
    const file = new Uint8Array(4096 + 65_536);
    const view = new DataView(file.buffer);
    file.set(new TextEncoder().encode('ElfFile\0'), 0);
    view.setUint16(40, 4096, true);
    file.set(new TextEncoder().encode('ElfChnk\0'), 4096);
    // A chunk that Windows has not used, as it is in the 807 empty logs of four machines: the
    // number of its first event, no last one, no identifier of either, and all of it free.
    view.setBigUint64(4096 + 8, 1n, true);
    for (const at of [16, 24, 32]) view.setBigUint64(4096 + at, 0xffff_ffff_ffff_ffffn, true);
    view.setUint32(4096 + 40, 128, true);
    view.setUint32(4096 + 48, 512, true);
    expect(await linesOf(file)).toEqual([]);
  });

  it('gives the oldest events first, wherever they are in the file', async () => {
    // A log that is full goes on from its beginning, over the oldest ones.
    const [newer, older] = [read('sysmon'), read('wmi')];
    // Each chunk says the number of its first event.
    new DataView(newer.buffer, newer.byteOffset).setBigUint64(4096 + 24, 900n, true);
    new DataView(older.buffer, older.byteOffset).setBigUint64(4096 + 24, 899n, true);
    const [first, ...others] = await eventsIn(new Uint8Array([...newer, ...older.subarray(4096)]));
    expect(first?.System.Channel).toBe('Microsoft-Windows-WMI-Activity/Operational');
    expect(others.map(({ System }) => System.Channel)).toEqual(
      Array.from({ length: 3 }, () => 'Microsoft-Windows-Sysmon/Operational'),
    );
  });
});

/** Writes a chunk with one event, in the binary XML of Windows. */
function chunkWith(write: (at: (place: number) => Writer) => void): Uint8Array<ArrayBuffer> {
  const file = new Uint8Array(4096 + 65_536);
  const view = new DataView(file.buffer);
  const text = (at: number, value: string) => file.set(new TextEncoder().encode(value), at);
  text(0, 'ElfFile\0');
  view.setUint16(40, 4096, true);
  text(4096, 'ElfChnk\0');
  view.setUint32(4096 + 48, 65_536, true);
  // One event as long as there is room for.
  view.setUint32(4096 + 512, 0x00002a2a, true);
  view.setUint32(4096 + 516, 65_536 - 512, true);
  write((place) => new Writer(view, 4096 + place));
  return file;
}
class Writer {
  constructor(
    private readonly view: DataView,
    private at: number,
  ) {}
  get place() {
    return this.at - 4096;
  }
  u8(...values: number[]): this {
    for (const value of values) this.view.setUint8(this.at++, value);
    return this;
  }
  u16(value: number): this {
    this.view.setUint16(this.at, value, true);
    this.at += 2;
    return this;
  }
  u32(value: number): this {
    this.view.setUint32(this.at, value, true);
    this.at += 4;
    return this;
  }
  /**
   * `<name>` with nothing before its content. The name is right there. Only an element of a template
   * says what it depends on.
   */
  open(name: string, { inTemplate } = { inTemplate: true }): this {
    this.u8(0x01);
    if (inTemplate) this.u16(0);
    this.u32(0);
    this.u32(this.place + 4)
      .u32(0)
      .u16(0)
      .u16(name.length);
    for (const letter of `${name}\0`) this.u16(letter.charCodeAt(0));
    return this.u8(0x02);
  }
  /** An element of a template once more, with the name that is written at `name`. */
  again(name: number): this {
    return this.u8(0x01).u16(0).u32(0).u32(name).u8(0x02);
  }
}

/** Where the first event says what it is, and where the test puts its template. */
const EVENT = 512 + 24;
const TEMPLATE = 40_000;
/** An event that is there whole. */
const WHOLE = { inTemplate: false };

describe('an .evtx that nobody should trust', () => {
  it('reads what the test itself writes', async () => {
    const file = chunkWith((at) => {
      at(EVENT)
        .u8(0x0f, 1, 1, 0)
        .open('Event', WHOLE)
        .u8(0x05, 0x01)
        .u16(2)
        .u16(0x68)
        .u16(0x69)
        .u8(0x04, 0);
    });
    expect(await linesOf(file)).toEqual(['{"Event":"hi"}']);
  });

  it('does not write what a few bytes ask for a million times', async () => {
    // Each value is the same template again, which puts its value in it a hundred times.
    const file = chunkWith((at) => {
      const template = at(TEMPLATE + 24)
        .u8(0x0f, 1, 1, 0)
        .open('Event');
      for (let n = 0; n < 100; n += 1) template.u8(0x0d).u16(0).u8(0x21);
      template.u8(0x04, 0);
      const event = at(EVENT);
      const LEVELS = 12;
      for (let level = LEVELS; level > 0; level -= 1) {
        event.u8(0x0f, 1, 1, 0).u8(0x0c, 1).u32(1).u32(TEMPLATE).u32(1);
        event.u16((level - 1) * 26).u8(level === 1 ? 0x00 : 0x21, 0);
      }
    });
    const start = performance.now();
    expect(await linesOf(file)).toEqual(['null']);
    expect(performance.now() - start).toBeLessThan(5_000);
  });

  it.each([
    ['a name that is outside', (w: Writer) => w.u8(0x01).u32(0).u32(0xffff_fff0)],
    [
      'more values than there is room for',
      (w: Writer) => w.u8(0x0c, 1).u32(1).u32(TEMPLATE).u32(0xffff_ffff),
    ],
    [
      'a template that has itself inside',
      (w: Writer) =>
        w
          .u8(0x0c, 1)
          .u32(1)
          .u32(EVENT - 24)
          .u32(0),
    ],
    ['an element without an end', (w: Writer) => w.open('Event', WHOLE).u8(0x3f)],
    ['nothing', (w: Writer) => w.u8(0)],
  ])('goes on after %s', async (_, write) => {
    expect(await linesOf(chunkWith((at) => write(at(EVENT))))).toEqual(['null']);
  });

  it('ends where the elements go deeper than anything goes', async () => {
    const file = chunkWith((at) => {
      const event = at(EVENT);
      for (let n = 0; n < 1_000; n += 1) event.open('a', WHOLE);
    });
    expect(await linesOf(file)).toEqual(['null']);
  });

  it('gives a line for each event of a file that is broken anywhere', async () => {
    const whole = read('sysmon');
    // The same places each time.
    let seed = 7;
    const next = (max: number) => {
      seed = (seed * 1_103_515_245 + 12_345) % 2 ** 31;
      return seed % max;
    };
    let fewer = 0;
    for (let time = 0; time < 400; time += 1) {
      const broken = whole.slice();
      const places = Array.from({ length: 1 + (time % 20) }, () => next(8_000));
      for (const place of places) broken[4096 + place] = next(256);
      const lines = await linesOf(broken);
      for (const line of lines) expect(() => JSON.parse(line) as Json).not.toThrow();
      // The chunk says that it has three, where the numbers of its first and of its last event
      // are, and its first event has to be one for it to be a chunk at all.
      const head = places.some(
        (place) => (place >= 24 && place < 40) || (place >= 512 && place < 516),
      );
      if (head) fewer += lines.length < 3 ? 1 : 0;
      else expect(lines, `broken at ${places.join(', ')}`).toHaveLength(3);
    }
    // With those numbers broken there is nothing to go by, and that is seldom.
    expect(fewer).toBeLessThan(40);
    // And one that somebody cut: its chunk says that it had three, and they are not there.
    expect(await linesOf(whole.slice(0, 5_000))).toEqual(['null', 'null', 'null']);
    expect(await linesOf(whole.slice(0, 100))).toEqual([]);
    // Cut before the place that says where its chunks begin, it threw (review of 0.4.4, R06).
    for (const size of [8, 20, 41, 42]) expect(await linesOf(whole.slice(0, size))).toEqual([]);
  });

  // Before-next review, R08. The length of an event is in the file, and whoever wrote it chose it.
  describe('an event whose length is not true', () => {
    const whole = read('sysmon');
    const view = (bytes: Uint8Array<ArrayBuffer>) => new DataView(bytes.buffer);
    /** Where each of its three events begins, in the file. */
    const starts = (() => {
      const places: number[] = [];
      for (let at = 4096 + 512; places.length < 3; at += view(whole).getUint32(at + 4, true)) {
        places.push(at);
      }
      return places;
    })();
    const [first = 0, second = 0, third = 0] = starts;
    const channels = (lines: string[]) =>
      lines.map((line) =>
        line === 'null' ? null : (JSON.parse(line) as { Event: Event }).Event.System.EventRecordID,
      );

    it('has three events as Windows wrote it', async () => {
      expect(channels(await linesOf(whole))).toHaveLength(3);
      expect(view(whole).getUint32(first, true)).toBe(0x2a2a);
      expect(third).toBeGreaterThan(second);
    });

    it.each([0, 24, 0xffff_ffff, 60_000])(
      'does not take the rest of its chunk with it: %d',
      async (size) => {
        const broken = whole.slice();
        view(broken).setUint32(second + 4, size, true);
        const [one, ...rest] = channels(await linesOf(broken));
        expect(one).not.toBeNull();
        expect(rest).toEqual([null, null]);
      },
    );

    it('does not hide the event after it', async () => {
      // As long as itself and the next one: what a tool that hides events writes.
      const broken = whole.slice();
      view(broken).setUint32(first + 4, third - first, true);
      const before = channels(await linesOf(whole));
      expect(channels(await linesOf(broken))).toEqual([before[0], before[2], null]);
    });

    it('is said of a chunk that lost its mark too', async () => {
      const broken = whole.slice();
      broken.fill(0, 4096, 4096 + 8);
      expect(channels(await linesOf(broken))).toEqual(channels(await linesOf(whole)));
      // And a part of the file that has nothing is no chunk.
      const more = new Uint8Array(whole.length + 65_536);
      more.set(whole);
      expect(await linesOf(more)).toHaveLength(3);
    });
  });

  // Before-next review, R07. Small events that share one long value.
  describe('events that say more than their chunk has', () => {
    /** `events` of them with the same template, which has one value `times` times. */
    function sharing(events: number, times: number, value: (bytes: Uint8Array) => void) {
      const file = new Uint8Array(4096 + 65_536);
      const view = new DataView(file.buffer);
      file.set(new TextEncoder().encode('ElfFile\0'), 0);
      view.setUint16(40, 4096, true);
      file.set(new TextEncoder().encode('ElfChnk\0'), 4096);
      view.setBigUint64(4096 + 24, 1n, true);
      view.setBigUint64(4096 + 32, BigInt(events), true);
      let at = 4096 + 512;
      let template = 0;
      const sizes: number[] = [];
      for (let n = 0; n < events; n += 1) {
        const start = at;
        view.setUint32(at, 0x2a2a, true);
        const writer = new Writer(view, at + 24).u8(0x0f, 1, 1, 0).u8(0x0c, 1).u32(7);
        if (n === 0) {
          template = writer.place + 4;
          writer.u32(template);
          const head = writer.place;
          const data = new Writer(view, 4096 + head + 24).u8(0x0f, 1, 1, 0).open('E');
          for (let time = 0; time < times; time += 1) data.u8(0x0d).u16(0).u8(0x01);
          data.u8(0x04, 0);
          view.setUint32(4096 + head + 20, data.place - head - 24, true);
          at = 4096 + data.place;
        } else {
          at = 4096 + writer.u32(template).place;
        }
        // One value, a text; how long it is comes below, when it is known where it ends.
        view.setUint32(at, 1, true);
        sizes.push(at + 4);
        view.setUint8(at + 6, 0x01);
        at += 8;
        view.setUint32(start + 4, at - start, true);
      }
      view.setUint32(4096 + 48, at - 4096, true);
      // What follows the last event is the value of each of them.
      value(file.subarray(at));
      for (const place of sizes) {
        view.setUint16(place, Math.min(65_534, (file.length - place - 4) & ~1), true);
      }
      return file;
    }
    const zerosAndALetter = (bytes: Uint8Array) => {
      bytes[bytes.length - 2] = 0x78;
    };
    const controlCharacters = (bytes: Uint8Array) => {
      for (let at = 0; at < bytes.length; at += 2) bytes[at] = 1 + (at % 7);
    };

    it('reads what the test itself writes', async () => {
      const file = sharing(3, 2, (bytes) => bytes.set([0x68, 0, 0x69, 0]));
      const lines = await linesOf(file);
      expect(lines).toHaveLength(3);
      // The value of the last one is what comes after it, without the zeros that end it.
      expect(JSON.parse(lines[2] ?? '')).toEqual({ E: 'hihi' });
    });

    it('are not read past what a chunk can say', async () => {
      // 400 events of 40 bytes, each with up to 30,000 characters 64 times.
      const lines = await linesOf(sharing(400, 64, controlCharacters));
      expect(lines).toHaveLength(400);
      expect(lines.join('').length).toBeLessThan(4 * 1024 * 1024 + 400 * 4);
      expect(lines.filter((line) => line === 'null').length).toBeGreaterThan(390);
    });

    // Thirty chunks, each with one event that has 30,000 zeros and a letter 64 times. With the
    // expression that was there each of them took twenty seconds, so this would not end in time.
    it(
      'take no longer for a text of zeros that ends with a letter',
      { timeout: 60_000 },
      async () => {
        const one = sharing(1, 64, zerosAndALetter);
        const file = new Uint8Array(4096 + 30 * 65_536);
        file.set(one);
        for (let n = 1; n < 30; n += 1) file.set(one.subarray(4096), 4096 + n * 65_536);
        expect(await linesOf(file)).toHaveLength(30);
      },
    );
  });

  // Review of version 0.4.4, R05. Small events that ask for much and say nothing: a chunk has room
  // for a thousand of them. A log of 70 kB with forty took a minute and a half, and all of it in
  // one step of the page, which could not even be told to stop.
  describe('events that ask for more than their chunk has', () => {
    type Kind = 'values' | 'nothing' | 'unseen';
    /**
     * `events` of them with one template, `<E>`, in which their only value goes `times` times:
     * - `values`: it is a piece of XML, another template that says that it has 16,000 values;
     * - `nothing`: it is empty;
     * - `unseen`: it is a long text, in an attribute that is not written, `xmlns`.
     */
    function asking(events: number, times: number, kind: Kind): Uint8Array<ArrayBuffer> {
      const file = new Uint8Array(4096 + 65_536);
      const view = new DataView(file.buffer);
      file.set(new TextEncoder().encode('ElfFile\0'), 0);
      view.setUint16(40, 4096, true);
      file.set(new TextEncoder().encode('ElfChnk\0'), 4096);
      view.setBigUint64(4096 + 24, 1n, true);
      view.setBigUint64(4096 + 32, BigInt(events), true);
      // The two templates go last. Before each, 24 bytes that say how long it is.
      const empty = 65_536 - 40;
      const outer = empty - 4 * times - 120;
      new Writer(view, 4096 + empty + 24).u8(0x0f, 1, 1, 0, 0);
      view.setUint32(4096 + empty + 20, 5, true);
      const template = new Writer(view, 4096 + outer + 24).u8(0x0f, 1, 1, 0);
      const name = (text: string) => {
        template
          .u32(template.place + 4)
          .u32(0)
          .u16(0)
          .u16(text.length);
        for (const letter of `${text}\0`) template.u16(letter.charCodeAt(0));
      };
      if (kind === 'unseen') {
        // `<E xmlns="...">`: an element with attributes, how long they are, and one of them.
        template.u8(0x41).u16(0).u32(0);
        name('E');
        template.u32(0).u8(0x06);
        name('xmlns');
      } else {
        template.open('E');
      }
      const type = { values: 0x21, nothing: 0x00, unseen: 0x01 }[kind];
      for (let time = 0; time < times; time += 1) template.u8(0x0d).u16(0).u8(type);
      template.u8(kind === 'unseen' ? 0x03 : 0x04, 0);
      view.setUint32(4096 + outer + 20, template.place - outer - 24, true);

      let at = 4096 + 512;
      for (let n = 0; n < events; n += 1) {
        const start = at;
        view.setUint32(at, 0x2a2a, true);
        const event = new Writer(view, at + 24).u8(0x0f, 1, 1, 0).u8(0x0c, 1).u32(7).u32(outer);
        // One value: how long it is and of which type, and then the value itself.
        const after = event.place + 8;
        const size = { values: 14, nothing: 0, unseen: Math.min(60_000, (65_536 - after) & ~1) };
        event.u32(1).u16(size[kind]).u8(type, 0);
        // Another template, the empty one, with as many values as there is room to say.
        if (kind === 'values') event.u8(0x0c, 1).u32(8).u32(empty).u32(16_000);
        at = 4096 + event.place;
        view.setUint32(start + 4, at - start, true);
      }
      if (at - 4096 > outer) throw new Error('the events do not fit before the templates');
      view.setUint32(4096 + 48, at - 4096, true);
      return file;
    }
    const read = (lines: string[]) => lines.filter((line) => line !== 'null').length;

    it('reads what the test itself writes', async () => {
      for (const kind of ['values', 'nothing', 'unseen'] as const) {
        expect(await linesOf(asking(3, 2, kind)), kind).toEqual(Array(3).fill('{"E":null}'));
      }
    });

    it('does not read sixteen thousand values a thousand times for one event', async () => {
      // Each took a third of a second, and a chunk has room for five hundred with 8,000 times.
      const lines = await linesOf(asking(3, 1_000, 'values'));
      expect(lines).toEqual(['null', 'null', 'null']);
    });

    it('does not go on with a chunk whose events asked for a hundred times what any real one does', async () => {
      // 400 events of 46 bytes that go over 10,000 empty values each: four million in 64 kB. The
      // chunk that asked for the most in 1,549 real logs asked for 19,500.
      const lines = await linesOf(asking(400, 10_000, 'nothing'));
      expect(lines).toHaveLength(400);
      expect(read(lines)).toBeGreaterThan(150);
      expect(read(lines)).toBeLessThan(250);
    });

    it('counts what is read and never written', async () => {
      // 400 events that each read a text of up to 60,000 bytes 64 times, where nobody sees it.
      const lines = await linesOf(asking(400, 64, 'unseen'));
      expect(lines).toHaveLength(400);
      expect(read(lines)).toBeGreaterThan(20);
      expect(read(lines)).toBeLessThan(80);
    });
  });

  // After-0.4.4 review, R02. Small events that ask for little and say much: what a template has
  // of its own, a text or the name of an element, is read once and is there each time that the
  // template is used. A log of 70 kB with 140 of them took a minute, all of it in one step of the
  // page, to give no line: each was more than a text can hold.
  describe('events that say what a template has as many times as they use it', () => {
    type Kind = 'text' | 'names';
    const TOP = 4_096;
    const MIDDLE = 5_120;
    const INNER = 6_144;
    /**
     * `events` of them, each with the same three templates, one inside another: `<Event>` has
     * its only value `times` times, which is `<m>` with its only value `times` times, which is:
     * - `text`: `<a>` with a text of its own, of `letters` control characters;
     * - `names`: 24 elements, one inside another, with the same name of `letters` letters.
     */
    function saying(
      events: number,
      times: number,
      letters: number,
      kind: Kind,
    ): Uint8Array<ArrayBuffer> {
      const file = new Uint8Array(4096 + 65_536);
      const view = new DataView(file.buffer);
      file.set(new TextEncoder().encode('ElfFile\0'), 0);
      view.setUint16(40, 4096, true);
      file.set(new TextEncoder().encode('ElfChnk\0'), 4096);
      view.setBigUint64(4096 + 24, 1n, true);
      view.setBigUint64(4096 + 32, BigInt(events), true);
      const template = (place: number, name: string) =>
        new Writer(view, 4096 + place + 24).u8(0x0f, 1, 1, 0).open(name);
      for (const [place, name] of [
        [TOP, 'Event'],
        [MIDDLE, 'm'],
      ] as const) {
        const outer = template(place, name);
        for (let time = 0; time < times; time += 1) outer.u8(0x0d).u16(0).u8(0x21);
        outer.u8(0x04, 0);
      }
      if (kind === 'text') {
        const inner = template(INNER, 'a').u8(0x05, 0x01).u16(letters);
        for (let n = 0; n < letters; n += 1) inner.u16(1);
        inner.u8(0x04, 0);
      } else {
        // The name is written after the first element that has it: 24 bytes of the template, four
        // of what it is, and eleven of the element up to where its name is.
        const inner = template(INNER, 'n'.repeat(letters));
        for (let n = 1; n < 24; n += 1) inner.again(INNER + 24 + 4 + 11);
        for (let n = 0; n < 24; n += 1) inner.u8(0x04);
        inner.u8(0);
      }
      let at = 4096 + 512;
      for (let n = 0; n < events; n += 1) {
        const start = at;
        view.setUint32(at, 0x2a2a, true);
        // The first template with one value, which is the second one with one value, which is
        // the third one with none.
        const event = new Writer(view, at + 24).u8(0x0f, 1, 1, 0).u8(0x0c, 1).u32(7).u32(TOP);
        event.u32(1).u16(40).u8(0x21, 0);
        event.u8(0x0f, 1, 1, 0).u8(0x0c, 1).u32(8).u32(MIDDLE).u32(1).u16(18).u8(0x21, 0);
        event.u8(0x0f, 1, 1, 0).u8(0x0c, 1).u32(9).u32(INNER).u32(0);
        at = 4096 + event.place;
        view.setUint32(start + 4, at - start, true);
      }
      if (at - 4096 > TOP) throw new Error('the events do not fit before the templates');
      view.setUint32(4096 + 48, at - 4096, true);
      return file;
    }

    it('reads what the test itself writes', async () => {
      const a = ['\u0001\u0001', '\u0001\u0001'];
      expect(
        (await linesOf(saying(2, 2, 2, 'text'))).map((line) => JSON.parse(line) as Json),
      ).toEqual(Array(2).fill({ Event: { m: [{ a }, { a }] } }));
      const [line = ''] = await linesOf(saying(1, 1, 3, 'names'));
      // One inside another, inside the two that are above them.
      expect(line.match(/"nnn":/g)).toHaveLength(24);
      expect(line.endsWith(`null${'}'.repeat(26)}`)).toBe(true);
    });

    // Each of these events says more than a text can hold. Making the line was what took the
    // time, half a second for each one, so what is asked here is that nobody begins to make it.
    it.each([
      ['a text of 20,000 characters 4,489 times', 67, 'text'],
      ['a name of 20,000 letters 38,400 times', 40, 'names'],
    ] as const)('does not begin to write %s', async (_, times, kind) => {
      const file = saying(3, times, 20_000, kind);
      const written = vi.spyOn(JSON, 'stringify');
      const lines = await linesOf(file);
      const began = written.mock.calls.length;
      written.mockRestore();
      expect(lines).toEqual(['null', 'null', 'null']);
      expect(began).toBe(0);
    });

    it('still gives an event that says as much as a real one does', async () => {
      // A text of 2,000 characters a hundred times: 200,000, and the most that a chunk of 278
      // real logs said with all its events was 153,000.
      const lines = await linesOf(saying(2, 10, 2_000, 'text'));
      expect(lines.map(({ length }) => length > 1_000_000)).toEqual([true, true]);
    });
  });
});
