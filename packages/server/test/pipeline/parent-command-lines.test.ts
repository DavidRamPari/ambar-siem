/**
 * The parent's command line in the events of Sysmon for Linux (S15b): completed from the
 * parent's own event and from nothing else, with what was logged beside it, whatever is
 * asked of the memory and of the database that it looks parents up in.
 */
import { PARENT_COMMAND_LINE_LOGGED, type NormalizedEvent } from '@centinela/shared';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';
import { describe, expect, it, vi } from 'vitest';
import {
  createParentCommandLines,
  LOOKUP_PAUSE_MS,
  LOOKUPS_AT_ONCE,
  MAX_LOOKUPS,
  type ProcessKey,
  type ProcessStartReader,
} from '../../src/pipeline/parent-command-lines.js';

const TIME = '2026-12-23T01:33:15.481Z';
/** An event of Sysmon for Linux with the fields that matter here. */
const sysmonEvent = (
  spec: Pick<NormalizedEvent, 'host' | 'action' | 'logsources' | 'fields'> & { message?: string },
): NormalizedEvent => ({
  id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
  ts: TIME,
  ingestedAt: TIME,
  source: 'journald',
  category: 'process',
  outcome: 'success',
  message: '<Event></Event>',
  ...spec,
});

const guid = (n: number) => `{0a1b2c3d-24db-6b2b-9d30-${n.toString(16).padStart(12, '0')}}`;

interface Process {
  n: number;
  pid?: number;
  host?: string;
  commandLine: string;
}

const SYSMON = [
  { product: 'linux', category: 'process_creation' },
  { product: 'linux', service: 'sysmon' },
];

/** The start of a process; `logged` is what Sysmon wrote of its parent's command line. */
function start(process: Process, parent?: Process & { logged?: string }): NormalizedEvent {
  const { host = 'app-01', n, pid = n, commandLine } = process;
  const short = parent && (parent.logged ?? parent.commandLine.split(' ')[0] ?? '');
  return sysmonEvent({
    host,
    logsources: SYSMON,
    action: 'process_start',
    message: `<Event>${commandLine}</Event>`,
    fields: {
      ProcessGuid: guid(n),
      ProcessId: String(pid),
      CommandLine: commandLine,
      ParentProcessGuid: parent ? guid(parent.n) : '{00000000-0000-0000-0000-000000000000}',
      ParentProcessId: String(parent ? (parent.pid ?? parent.n) : 7),
      ParentImage: parent ? '/usr/bin/x' : '-',
      ParentCommandLine: short ?? '-',
      ...(short !== undefined && { 'process.parent.command_line': short }),
    },
  });
}

const end = ({ n, pid = n, host = 'app-01' }: Process): NormalizedEvent =>
  sysmonEvent({
    host,
    logsources: [{ product: 'linux', service: 'sysmon' }],
    action: 'process_end',
    fields: { ProcessGuid: guid(n), ProcessId: String(pid) },
  });

const git: Process = { n: 1, commandLine: 'git -p help' };
const shell: Process = { n: 2, commandLine: 'sh -c exec sh 0<&1' };
const parentOf = (event: NormalizedEvent) => event.fields.ParentCommandLine;

describe('the command line of a parent, for Sysmon for Linux', () => {
  it('takes it from the event of the parent, and keeps what was logged', async () => {
    const child = start(shell, git);
    const line = child.message;
    await createParentCommandLines().complete([start(git), child]);
    expect(child.fields).toMatchObject({
      ParentCommandLine: 'git -p help',
      'process.parent.command_line': 'git -p help',
      [PARENT_COMMAND_LINE_LOGGED]: 'git',
    });
    expect(child.message).toBe(line);
  });

  it('remembers it from one batch to the next', async () => {
    const parents = createParentCommandLines();
    await parents.complete([start(git)]);
    const child = start(shell, git);
    await parents.complete([child]);
    expect(parentOf(child)).toBe('git -p help');
  });

  it('finds a parent that was logged after its child in the same batch', async () => {
    const child = start(shell, git);
    await createParentCommandLines().complete([child, start(git)]);
    expect(parentOf(child)).toBe('git -p help');
  });

  it('completes a child that is logged after its parent ended', async () => {
    const child = start(shell, git);
    await createParentCommandLines().complete([start(git), end(git), child]);
    expect(parentOf(child)).toBe('git -p help');
  });

  it('tells apart the processes that Sysmon gives one GUID to, by their id', async () => {
    // Three python3 that start within a second (microsoft/Sysmon-Linux#84).
    const runs = ['one', 'two', 'three'].map((name, i) => ({
      n: 9,
      pid: 5781 + i,
      commandLine: `python3 ${name}.py`,
    }));
    const children = runs.map((run, i) => start({ n: 20 + i, commandLine: 'id' }, run));
    await createParentCommandLines().complete([...runs.map((run) => start(run)), ...children]);
    expect(children.map(parentOf)).toEqual([
      'python3 one.py',
      'python3 two.py',
      'python3 three.py',
    ]);
  });

  it('takes nothing from another host', async () => {
    const child = start({ ...shell, host: 'web-01' }, git);
    await createParentCommandLines().complete([start(git), child]);
    expect(parentOf(child)).toBe('git');
    expect(child.fields).not.toHaveProperty([PARENT_COMMAND_LINE_LOGGED]);
  });

  it('takes nothing from another source, which anybody on the host may write to', async () => {
    const forged = start({ ...git, commandLine: 'git status' });
    forged.source = 'sysmon_linux';
    const child = start(shell, git);
    const parents = createParentCommandLines();
    await parents.complete([start(git), forged, child]);
    expect(parentOf(child)).toBe('git -p help');
    const orphan = start(shell, git);
    await createParentCommandLines().complete([forged, orphan]);
    expect(parentOf(orphan)).toBe('git');
  });

  it.each([
    ['another program', 'node'],
    ['a longer word', 'gi'],
    ['the whole already', 'git -p help'],
    ['no value', '-'],
  ])('changes nothing when Sysmon logged %s', async (_what, logged) => {
    const child = start(shell, { ...git, logged });
    const before = structuredClone(child);
    await createParentCommandLines().complete([start(git), child]);
    expect(child).toEqual(before);
  });

  it('changes nothing when the parent has no name, or none that Sysmon writes', async () => {
    const orphan = start(shell);
    const unnamed = start(shell, git);
    unnamed.fields.ParentProcessGuid = '{00000000-0000-0000-0000-000000000000}';
    const forged = start(shell, git);
    forged.fields.ParentProcessGuid = "{x' | y}";
    const asked: ProcessKey[][] = [];
    const parents = createParentCommandLines({
      readStarts: (wanted) => {
        asked.push([...wanted]);
        return Promise.resolve([]);
      },
    });
    const before = structuredClone([orphan, unnamed, forged]);
    await parents.complete([start(git), orphan, unnamed, forged]);
    expect([orphan, unnamed, forged]).toEqual(before);
    expect(asked).toEqual([]);
  });

  it('leaves the events of any other source alone', async () => {
    const child = start(shell, git);
    child.logsources = [{ product: 'windows', service: 'sysmon' }];
    await createParentCommandLines().complete([start(git), child]);
    expect(parentOf(child)).toBe('git');
  });

  it('keeps 8,192 characters, which is what a rule reads', async () => {
    const java: Process = {
      n: 3,
      commandLine: `java -cp ${'/opt/app/lib/x.jar:'.repeat(900)} Main`,
    };
    const child = start(shell, java);
    await createParentCommandLines().complete([start(java), child]);
    expect(parentOf(child)).toBe(java.commandLine.slice(0, 8192));
  });

  it('keeps what its limit counts, and not the lines that the values were read from', async () => {
    // What a parser reads from a line is a piece of it, and to V8 a piece of 13 characters or more
    // is the line, which stays whole while the piece is kept. A server that took four million
    // events held the 30,000 events of its last starts, 50 MB of them, for 4 that the limit counted,
    // and whoever starts processes with long lines chooses how much more.
    setFlagsFromString('--expose-gc');
    const collect = runInNewContext('gc') as () => void;
    const used = () => {
      collect();
      return process.memoryUsage().heapUsed;
    };
    const parents = createParentCommandLines();
    const before = used();
    for (let n = 1; n <= 2000; n += 1) {
      const line = `${guid(n)} /usr/bin/program --with ${n} ${'x'.repeat(32_000)}`;
      const event = start({ n, commandLine: line.slice(39, 70) });
      event.fields.ProcessGuid = line.slice(0, 38);
      await parents.complete([event]);
    }
    // 64 MB of lines, of which it keeps 2,000 names and command lines.
    expect(used() - before).toBeLessThan(8_000_000);
    const child = start(shell, { n: 2000, commandLine: '/usr/bin/program --with 2000 xxx' });
    await parents.complete([child]);
    expect(parentOf(child)).toBe('/usr/bin/program --with 2000 xx');
  });

  describe('and the stored events', () => {
    const name = { source: 'journald', host: 'app-01', guid: guid(1), pid: '1' } as const;
    const stored = { ...name, commandLine: 'git -p help' };

    it('looks up a parent that it has not seen, once', async () => {
      const readStarts = vi.fn<ProcessStartReader>().mockResolvedValue([stored]);
      const parents = createParentCommandLines({ readStarts });
      const children = [start(shell, git), start({ n: 3, commandLine: 'id' }, git)];
      await parents.complete(children);
      const later = start({ n: 4, commandLine: 'ls' }, git);
      await parents.complete([later]);
      expect([...children, later].map(parentOf)).toEqual(Array(3).fill('git -p help'));
      expect(readStarts.mock.calls).toEqual([[[name]]]);
    });

    it('does not look again for a parent that is not there', async () => {
      const readStarts = vi.fn<ProcessStartReader>().mockResolvedValue([]);
      const parents = createParentCommandLines({ readStarts });
      const children = [start(shell, git), start(shell, git)];
      for (const child of children) await parents.complete([child]);
      expect(children.map(parentOf)).toEqual(['git', 'git']);
      expect(readStarts).toHaveBeenCalledTimes(1);
    });

    it('does not look for a parent that had nothing after its first word', async () => {
      const readStarts = vi.fn<ProcessStartReader>().mockResolvedValue([]);
      const bash: Process = { n: 5, commandLine: 'bash' };
      const child = start(shell, bash);
      await createParentCommandLines({ readStarts }).complete([start(bash), child]);
      expect(parentOf(child)).toBe('bash');
      expect(readStarts).not.toHaveBeenCalled();
    });

    it('looks up some at a time, and what is too much with a later batch', async () => {
      const readStarts = vi.fn<ProcessStartReader>((wanted) =>
        Promise.resolve(wanted.map((key) => ({ ...key, commandLine: `sh ${key.pid}.sh` }))),
      );
      const parents = createParentCommandLines({ readStarts });
      const batch = () =>
        Array.from({ length: MAX_LOOKUPS + 5 }, (_, i) =>
          start({ n: 5000 + i, commandLine: 'id' }, { n: 100 + i, commandLine: 'sh' }),
        );
      const asked = () => readStarts.mock.calls.map(([wanted]) => wanted.length);
      const first = batch();
      await parents.complete(first);
      expect(asked()).toEqual(Array(MAX_LOOKUPS / LOOKUPS_AT_ONCE).fill(LOOKUPS_AT_ONCE));
      expect(first.filter((event) => parentOf(event) !== 'sh')).toHaveLength(MAX_LOOKUPS);
      const second = batch();
      await parents.complete(second);
      expect(asked().at(-1)).toBe(5);
      expect(second.every((event) => parentOf(event) !== 'sh')).toBe(true);
    });

    it('stores the events as logged when the database fails, and lets it rest', async () => {
      let time = 0;
      const failure = new Error('connection terminated');
      const readStarts = vi
        .fn<ProcessStartReader>()
        .mockRejectedValueOnce(failure)
        .mockResolvedValue([stored]);
      const onError = vi.fn();
      const parents = createParentCommandLines({ readStarts, onError, now: () => time });
      const children = [start(shell, git), start(shell, git), start(shell, git)];
      await parents.complete(children.slice(0, 1));
      time = LOOKUP_PAUSE_MS - 1;
      await parents.complete(children.slice(1, 2));
      expect(readStarts).toHaveBeenCalledTimes(1);
      time = LOOKUP_PAUSE_MS;
      await parents.complete(children.slice(2));
      expect(children.map(parentOf)).toEqual(['git', 'git', 'git -p help']);
      expect(onError.mock.calls).toEqual([[failure]]);
    });
  });

  describe('and its memory', () => {
    const size = (process: Process) =>
      `journald app-01 ${guid(process.n)} ${process.n}`.length + process.commandLine.length;
    const processes = [11, 12, 13, 14].map((n) => ({ n, commandLine: `node server-${n}.js` }));
    const [a, b, c, d] = processes as [Process, Process, Process, Process];
    const known = async (parents: ReturnType<typeof createParentCommandLines>) => {
      const children = processes.map((process) => {
        const child = start(shell, process);
        // Without a name of its own, asking puts nothing in the memory that is asked about.
        delete child.fields.ProcessGuid;
        return child;
      });
      await parents.complete(children);
      const whole = new Set(children.map(parentOf));
      return processes.filter(({ commandLine }) => whole.has(commandLine)).map(({ n }) => n);
    };

    it('forgets what was used longest ago when it is full', async () => {
      const parents = createParentCommandLines({ maxCharacters: 3 * size(a) });
      await parents.complete([start(a), start(b), start(c)]);
      await parents.complete([start({ n: 30, commandLine: '' }, a)]);
      await parents.complete([start(d)]);
      expect(await known(parents)).not.toContain(b.n);
      expect(await known(parents)).toContain(a.n);
    });

    it('forgets those that ended before any that runs', async () => {
      const parents = createParentCommandLines({ maxCharacters: 3 * size(a) });
      await parents.complete([start(a), start(b), start(c), end(c), start(d)]);
      const kept = await known(parents);
      expect(kept).toContain(b.n);
      expect(kept).not.toContain(c.n);
    });

    it('keeps the last thousand that ended, however much room is left', async () => {
      const parents = createParentCommandLines();
      const many = Array.from({ length: 1001 }, (_, i) => ({
        n: 1000 + i,
        commandLine: `node job-${i}.js`,
      }));
      await parents.complete(many.flatMap((process) => [start(process), end(process)]));
      const children = many.slice(0, 2).map((process) => start(shell, process));
      await parents.complete(children);
      expect(children.map(parentOf)).toEqual(['node', 'node job-1.js']);
    });

    it('forgets the oldest as fast when it has been full for long (S18-S31 review)', async () => {
      // As many as fit, of the shortest: 8 million characters are some 130,000 of these.
      const parents = createParentCommandLines();
      const batch = (from: number) =>
        Array.from({ length: 1000 }, (_, i) => start({ n: from + i, commandLine: 'sh -c id' }));
      for (let n = 0; n < 120_000; n += 1000) await parents.complete(batch(n));
      // Every one more has the oldest forgotten, and to find it the places of those that left
      // before were passed over each time: up to 160,000 of them, then few, then many again.
      // These 300,000 took 30 seconds, a thousand of them from 3 ms to 226, and take one.
      const started = performance.now();
      for (let n = 120_000; n < 420_000; n += 1000) await parents.complete(batch(n));
      expect(performance.now() - started).toBeLessThan(6000);
      const child = start(shell, { n: 419_999, commandLine: 'sh -c id' });
      const old = start(shell, { n: 10, commandLine: 'sh -c id' });
      await parents.complete([child, old]);
      expect([child, old].map(parentOf)).toEqual(['sh -c id', 'sh']);
    }, 60_000);

    it('does not count one process twice', async () => {
      const parents = createParentCommandLines({ maxCharacters: 4 * size(a) });
      for (let i = 0; i < 50; i += 1) await parents.complete([start(a)]);
      await parents.complete([start(b), start(c), start(d)]);
      expect(await known(parents)).toContain(a.n);
    });
  });
});
