/**
 * What exceptions leave out is written down with the alerts there are meanwhile (S26). Counting
 * it never holds back an alert, an ingest call or a checkpoint, and a failed write loses none.
 */
import { describe, expect, it } from 'vitest';
import {
  createOrchestrator,
  type AlertWriteFailure,
  type BackgroundWork,
} from '../../src/pipeline/orchestrator.js';
import type {
  AlertCandidate,
  Checkpoint,
  Detector,
  IngestContext,
  LeftOut,
} from '../../src/pipeline/types.js';
import { candidateFor, fakeParser, recordingPublisher, recordingStore } from './fakes.js';

const T0 = Date.parse('2026-12-01T10:00:00Z');
const at = (seconds: number) => new Date(T0 + seconds * 1000).toISOString();
const DROPPED = new Error('Connection terminated unexpectedly');
const BAD_DATA = Object.assign(new Error('invalid byte sequence'), {
  severity: 'ERROR',
  code: '22021',
});

/** `alert` raises an alert; `normal` is left out by the exception with the name of its user. */
function detector(): Detector {
  let left: LeftOut[] = [];
  return {
    process(event) {
      if (event.action === 'normal') {
        left.push({ exceptionId: event.user ?? '', times: 1, last: event.ts });
      }
      return event.action === 'alert' ? [candidateFor(event)] : [];
    },
    flush: () => [],
    takeLeftOut() {
      const taken = left;
      left = [];
      return taken;
    },
    snapshot: () => ({}),
  };
}

function setup(
  fails: (call: number, candidates: AlertCandidate[]) => Error | undefined = () => undefined,
) {
  const written: Array<{ alerts: number; leftOut: LeftOut[] }> = [];
  const failures: AlertWriteFailure[] = [];
  const background: BackgroundWork[] = [];
  const saved: Checkpoint[] = [];
  let tick: (() => void) | undefined;
  let call = 0;
  const pipeline = createOrchestrator(
    {
      parsers: new Map([['linux_auth', fakeParser()]]),
      eventStore: recordingStore(),
      detector: detector(),
      alertSink: {
        upsert(candidates, leftOut = []) {
          call += 1;
          const error = fails(call, candidates);
          if (error !== undefined) return Promise.reject(error);
          written.push({ alerts: candidates.length, leftOut: [...leftOut] });
          return Promise.resolve({ created: [], updated: [] });
        },
      },
      publisher: recordingPublisher(),
      checkpoints: {
        load: () => Promise.resolve(null),
        save: (checkpoint) => Promise.resolve(void saved.push(checkpoint)),
      },
    },
    {
      onAlertWriteError: (failure) => failures.push(failure),
      onBackgroundError: (_err, work) => background.push(work),
      timers: {
        set: (callback) => (tick = callback),
        clear: () => (tick = undefined),
      },
    },
  );
  const ctx: IngestContext = {
    source: 'linux_auth',
    host: 'web-01',
    receivedAt: new Date(T0 + 3_600_000),
    timezone: 'UTC',
  };
  return {
    pipeline,
    written,
    failures,
    background,
    saved,
    send: (...lines: string[]) => pipeline.ingest(lines, ctx),
    /** The idle timer goes off, if one was set; the queue is empty afterwards. */
    idle: async () => {
      const callback = tick;
      tick = undefined;
      callback?.();
      await pipeline.drain();
      return callback !== undefined;
    },
  };
}

describe('what exceptions leave out', () => {
  it('is written with the alerts, each exception once', async () => {
    const run = setup();
    await run.send(
      `${at(1)} a normal`,
      `${at(2)} b alert`,
      `${at(3)} a normal`,
      `${at(0)} c normal`,
    );
    expect(run.written).toEqual([
      {
        alerts: 1,
        leftOut: [
          { exceptionId: 'c', times: 1, last: at(0) },
          { exceptionId: 'a', times: 2, last: at(3) },
        ],
      },
    ]);
  });

  it('is written when there is no alert, and nothing is when there is nothing', async () => {
    const run = setup();
    await run.send(`${at(1)} a login`);
    expect(run.written).toEqual([]);
    await run.send(`${at(2)} a normal`);
    expect(run.written).toEqual([
      { alerts: 0, leftOut: [{ exceptionId: 'a', times: 1, last: at(2) }] },
    ]);
  });

  it('waits with the alerts of a write that fails, and more is added to it', async () => {
    const run = setup((call) => (call === 1 ? DROPPED : undefined));
    await run.send(`${at(5)} a normal`, `${at(6)} b alert`);
    expect(run.written).toEqual([]);
    expect(run.failures).toMatchObject([{ held: 1, dropped: [] }]);
    // One that is older than the last it left out.
    await run.send(`${at(4)} a normal`);
    expect(run.written).toEqual([
      { alerts: 1, leftOut: [{ exceptionId: 'a', times: 2, last: at(5) }] },
    ]);
  });

  it('fails apart from the alerts when there is none, and is tried again', async () => {
    const run = setup((call) => (call <= 2 ? DROPPED : undefined));
    const summary = await run.send(`${at(1)} a normal`);
    expect(summary.accepted).toBe(1);
    expect(run.background).toEqual(['left-out-counters']);
    expect(run.failures).toEqual([]);
    expect(run.pipeline.stats().heldAlerts).toBe(0);
    // Nothing else arrives: the idle timer goes on until it is written.
    expect(await run.idle()).toBe(true);
    expect(await run.idle()).toBe(false);
    expect(run.written).toEqual([
      { alerts: 0, leftOut: [{ exceptionId: 'a', times: 1, last: at(1) }] },
    ]);
  });

  it('is not lost when the database refuses an alert for what it is', async () => {
    const run = setup((_call, candidates) =>
      candidates.some((candidate) => candidate.dedupKey.endsWith('|mallory'))
        ? BAD_DATA
        : undefined,
    );
    await run.send(`${at(1)} mallory alert`, `${at(2)} b alert`, `${at(3)} a normal`);
    expect(run.failures).toMatchObject([{ held: 0, dropped: [{}] }]);
    await run.pipeline.drain();
    expect(run.written).toEqual([
      { alerts: 1, leftOut: [] },
      { alerts: 0, leftOut: [{ exceptionId: 'a', times: 1, last: at(3) }] },
    ]);
  });

  it('is written before a checkpoint, which does not wait for it', async () => {
    const run = setup((call) => (call <= 2 ? DROPPED : undefined));
    await run.send(`${at(1)} a normal`);
    expect(run.written).toEqual([]);
    expect(await run.pipeline.checkpoint()).toBe(true);
    expect(run.saved).toHaveLength(1);
    expect(run.background).toEqual(['left-out-counters', 'left-out-counters']);
    await run.send(`${at(2)} a login`);
    expect(run.written).toHaveLength(1);
  });
});
