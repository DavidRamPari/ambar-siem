/** Nothing stops the server for good (S74, ARCHITECTURE §7.9). */
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { putAside, readAside, setAsideSince, type SetAside } from '../../src/db/set-aside.js';
import { Hands, digestOfLine } from '../../src/watch/hands.js';
import { indexOf } from '../../src/watch/index.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('what the server has in its hands', () => {
  const seen = (hands: Hands) => new Hands(hands.memory).held;

  it('is seen from another thread, with whose line it is', () => {
    const hands = new Hands();
    expect(seen(hands)).toEqual({ what: 'nothing' });
    hands.from('caddy_access', 'próxy-01');
    hands.line('{"a":"ñ"');
    expect(seen(hands)).toEqual({
      what: 'line',
      source: 'caddy_access',
      host: 'próxy-01',
      length: 8,
      digest: digestOfLine('{"a":"ñ"'),
      sample: '{"a":"ñ"',
    });
    hands.event('01930f6e-8a4b-7c2d-9e1f-000000000001');
    expect(seen(hands)).toEqual({ what: 'event', id: '01930f6e-8a4b-7c2d-9e1f-000000000001' });
    hands.nothing();
    expect(seen(hands)).toEqual({ what: 'nothing' });
  });

  it('says that the server goes on with each line and each event', () => {
    const hands = new Hands();
    const before = hands.beats;
    hands.from('syslog', 'fw-01');
    hands.line('one');
    hands.line('two');
    hands.event('01930f6e-8a4b-7c2d-9e1f-000000000001');
    expect(new Hands(hands.memory).beats).toBe(before + 3);
    // To have nothing is not to go on: after the last one it is the timer that says it.
    hands.nothing();
    expect(hands.beats).toBe(before + 3);
  });

  it('knows a line again however long it is, and whatever it has', () => {
    for (const line of [
      '',
      '\0',
      'x\ud800y',
      'ñ'.repeat(40_000),
      `${'a'.repeat(65_535)}ñ and more`,
    ]) {
      const hands = new Hands();
      hands.from('syslog', 'fw-01');
      hands.line(line);
      const held = seen(hands);
      expect(held).toMatchObject({ length: line.length, digest: digestOfLine(line) });
      // The one after it does not have what is left of this one.
      hands.line('short');
      expect(seen(hands)).toMatchObject({ sample: 'short', digest: digestOfLine('short') });
    }
  });
});

describe('what is known of what was set aside', () => {
  const at = (minute: number): Date => new Date(Date.UTC(2026, 11, 27, 10, minute));
  const line = (minute: number, more: Partial<SetAside> = {}): SetAside => ({
    source: 'caddy_access',
    host: 'web-01',
    length: 5,
    digest: `digest ${minute}`,
    eventId: null,
    at: at(minute),
    ...more,
  });
  const log = 'caddy_access\0web-01';

  it('closes a log with three in an hour, until an hour after the last one', () => {
    expect(indexOf([line(0), line(10)]).closed.size).toBe(0);
    expect(indexOf([line(0), line(10), line(59)]).closed).toEqual(
      new Map([[log, at(59).getTime() + 3_600_000]]),
    );
    // Those of two hours are not together, and neither are those of two logs.
    expect(indexOf([line(0), line(30), line(61)]).closed.size).toBe(0);
    expect(indexOf([line(0), line(1), line(2, { host: 'web-02' })]).closed.size).toBe(0);
    // Something that was of no log closes none.
    const ofNone = { source: '', host: '', length: null, digest: null };
    expect(indexOf([line(0, ofNone), line(1, ofNone), line(2, ofNone)]).closed.size).toBe(0);
  });

  it('knows what an event said, and not one that only looks like it', () => {
    const said = {
      source: 'syslog',
      host: 'fw-01',
      ts: '2026-12-27T10:00:00.000Z',
      message: 'x',
    };
    const eventId = '01930f6e-8a4b-7c2d-9e1f-000000000001';
    const event = { length: null, digest: null, eventId };
    // One that is no longer stored says nothing, and is known by its id alone.
    const { again, events, says } = indexOf([line(0, { ...event, said }), line(1, event)]);
    expect(events).toEqual(new Set([eventId]));
    expect(again.size).toBe(1);
    expect(says(said)).toBe(true);
    for (const other of [
      { ...said, source: 'journald' },
      { ...said, host: 'fw-02' },
      { ...said, ts: '2026-12-27T10:00:00.001Z' },
      { ...said, message: 'x ' },
    ]) {
      expect(says(other)).toBe(false);
    }
  });
});

describe('a server that is stuck', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());
  beforeEach(async () => {
    await db.pool.query('TRUNCATE set_aside, alert_events, events, detector_checkpoints');
  });

  /** Sends deliveries to a server that starts for them, and says how it ended. */
  const send = (version: string, ...deliveries: string[]) => sendLater(0, version, ...deliveries);
  /** The same, to one whose clock is so many minutes later. */
  async function sendLater(minutes: number, version: string, ...deliveries: string[]) {
    const program = fileURLToPath(new URL('./stuck-server.ts', import.meta.url));
    const child = spawn(
      process.execPath,
      ['--conditions=@centinela/source', '--import', 'tsx', program, version, ...deliveries],
      {
        env: {
          ...process.env,
          DATABASE_URL: db.databaseUrl,
          TEST_SCHEMA: db.schema,
          LATER_MS: String(minutes * 60_000),
        },
      },
    );
    let out = '';
    child.stdout.on('data', (chunk: Buffer) => (out += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (out += chunk.toString()));
    const [code, signal] = (await once(child, 'close')) as [number | null, string | null];
    const last = out.trim().split('\n').at(-1) ?? '';
    return { code, signal, out, answer: code === 0 ? (JSON.parse(last) as unknown) : null };
  }
  const messages = async () =>
    (
      await db.pool.query<{ message: string }>(
        'SELECT message FROM events ORDER BY message COLLATE "C"',
      )
    ).rows.map(({ message }) => message);

  it('ends, and starts again without the line that it could not read', async () => {
    const delivery = 'one\ntwo NEVER READ\nthree';
    const first = await send('1.0.0', delivery);
    expect(first.signal, first.out).toBe('SIGKILL');
    // It says whose line it was, and not what it said.
    expect(first.out).toContain('"source":"syslog","host":"fw-01","length":14');
    expect(first.out).not.toContain('NEVER READ');
    expect(await messages()).toEqual([]);
    expect(await setAsideSince(db.pool, new Date(0))).toMatchObject([
      { source: 'syslog', host: 'fw-01', length: 14, digest: digestOfLine('two NEVER READ') },
    ]);

    // Whoever sent it tries again with the same.
    const second = await send('1.0.0', delivery);
    expect(second.answer, second.out).toEqual({
      accepted: 2,
      rejections: [{ line: 2, reason: 'set aside: it left the server stuck' }],
    });
    expect(await messages()).toEqual(['one', 'three']);
  }, 120_000);

  it('takes many that each take a while for what they are', async () => {
    // Ten lines of half a second, and then ten events of as much: five seconds each time in which
    // the server gives no turn to anything else, with a limit of three. None of them is stuck.
    const each = (said: string) => Array.from({ length: 10 }, (_, n) => `${said} ${n}`).join('\n');
    const { answer, signal, out } = await send(
      '1.0.0',
      each('READ SLOWLY'),
      each('LOOKED AT SLOWLY'),
    );
    expect(signal, out).toBeNull();
    expect(answer, out).toEqual({ accepted: 10, rejections: [] });
    expect(await messages()).toHaveLength(20);
    expect(await setAsideSince(db.pool, new Date(0))).toEqual([]);
  }, 120_000);

  it('does not look again at the event that its rules could not finish with', async () => {
    const first = await send('1.0.0', 'before', 'NEVER LOOKED AT');
    expect(first.signal, first.out).toBe('SIGKILL');
    // It was stored before the rules looked at it, so what is written says whose it is.
    expect(await messages()).toEqual(['NEVER LOOKED AT', 'before']);
    const [aside] = await setAsideSince(db.pool, new Date(0));
    expect(aside).toMatchObject({ source: 'syslog', host: 'fw-01', digest: null });
    const { rows } = await db.pool.query<{ id: string }>(
      "SELECT id FROM events WHERE message = 'NEVER LOOKED AT'",
    );
    expect(aside?.eventId).toBe(rows[0]?.id);

    // The server that starts looks at what the one before it had not, and this is among it.
    const second = await send('1.0.0', 'after');
    expect(second.answer, second.out).toEqual({ accepted: 1, rejections: [] });
  }, 120_000);

  it('refuses the line of that event when it is sent again', async () => {
    // The rules looked at it in the delivery that brought it, so whoever sent it had no answer.
    const delivery = 'one\nNEVER LOOKED AT\nthree';
    const first = await send('1.0.0', delivery);
    expect(first.signal, first.out).toBe('SIGKILL');

    const second = await send('1.0.0', delivery);
    expect(second.answer, second.out).toEqual({
      accepted: 2,
      rejections: [{ line: 2, reason: 'set aside: it left the server stuck' }],
    });
    // It was stuck once, so its log is not closed, and the event is stored once.
    expect(await setAsideSince(db.pool, new Date(0))).toHaveLength(1);
    expect((await messages()).filter((message) => message === 'NEVER LOOKED AT')).toHaveLength(1);
    const third = await send('1.0.0', 'four');
    expect(third.answer, third.out).toEqual({ accepted: 1, rejections: [] });
  }, 120_000);

  it('closes the log that brought three such events, whatever machine they name', async () => {
    for (const n of [1, 2, 3]) {
      const { signal, out } = await send('1.0.0', `OF ANOTHER NEVER LOOKED AT ${n}`);
      expect(signal, out).toBe('SIGKILL');
    }
    const log = { source: 'syslog', host: 'fw-01' };
    const aside = await setAsideSince(db.pool, new Date(0));
    expect(aside).toMatchObject([log, log, log]);
    const { answer, out } = await send('1.0.0', 'a line of the same log');
    const until = new Date((aside[0]?.at.getTime() ?? 0) + 3_600_000);
    expect(answer, out).toEqual({ closedUntil: until.toISOString() });
  }, 120_000);

  // Refused with the three, what was done just before them was seen by no rule (S90).
  it('loses nothing of a delivery that has three of them, and takes it an hour later', async () => {
    const delivery = 'what was done\nNEVER READ 1\nNEVER READ 2\nNEVER READ 3\nthe next thing';
    for (const n of [1, 2, 3]) {
      const { signal, out } = await send('1.0.0', delivery);
      expect(signal, `${n}: ${out}`).toBe('SIGKILL');
    }
    // Whoever sends is told to wait, and nothing of it is stored or counted as refused.
    const early = await sendLater(30, '1.0.0', delivery);
    expect(early.answer, early.out).toHaveProperty('closedUntil');
    expect(await messages()).toEqual([]);

    const then = await sendLater(61, '1.0.0', delivery);
    const reason = 'set aside: it left the server stuck';
    expect(then.answer, then.out).toEqual({
      accepted: 2,
      rejections: [2, 3, 4].map((line) => ({ line, reason })),
    });
    expect(await messages()).toEqual(['the next thing', 'what was done']);
  }, 120_000);

  it('is tried again by another version', async () => {
    const held = { what: 'line', source: 'syslog', host: 'fw-01', length: 3 } as const;
    const line = { ...held, digest: digestOfLine('one'), sample: 'o\0e' };
    await putAside(db.pool, line, '1.0.0', new Date());
    await putAside(db.pool, { what: 'nothing' }, '1.0.0', new Date());
    expect(await readAside(db.pool, '1.0.0')).toHaveLength(2);
    expect(await readAside(db.pool, '1.0.1')).toEqual([]);
    const { answer, out } = await send('1.0.1', 'one');
    expect(answer, out).toEqual({ accepted: 1, rejections: [] });
  }, 120_000);
});
