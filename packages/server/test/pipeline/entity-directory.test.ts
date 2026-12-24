/** What the pipeline tells the inventory of what arrives (S28, ARCHITECTURE §8.11). */
import { describe, expect, it } from 'vitest';
import { createPipeline, type BackgroundWork } from '../../src/pipeline/index.js';
import { createMemoryAlertSink } from '../../src/pipeline/memory-sink.js';
import type { EntityDirectory, SeenName } from '../../src/pipeline/types.js';
import { actionDetector, ctx, fakeParser } from './fakes.js';

function setup(note: EntityDirectory['note']) {
  const background: Array<[unknown, BackgroundWork]> = [];
  const pipeline = createPipeline({
    parsers: new Map([['linux_auth', fakeParser()]]),
    eventStore: { insertMany: () => Promise.resolve() },
    detector: actionDetector().detector,
    alertSink: createMemoryAlertSink(),
    directory: { note },
    onBackgroundError: (err, work) => background.push([err, work]),
  });
  return { pipeline, background };
}

describe('the inventory in the pipeline', () => {
  it('hears once of each call, with the names of the lines that were taken', async () => {
    const calls: Array<[SeenName[], Date]> = [];
    const { pipeline } = setup((names, at) => {
      calls.push([[...names], at]);
      return Promise.resolve();
    });
    await pipeline.ingest(
      ['2026-10-21T03:00:00Z alice login', 'garbage', '2026-10-21T03:00:01Z alice login'],
      ctx,
    );
    expect(calls).toHaveLength(1);
    const [names, at] = calls[0] ?? [];
    expect(at).toEqual(ctx.receivedAt);
    expect(names?.filter(({ kind }) => kind === 'host')).toHaveLength(1);
  });

  it('does not fail a call whose events are stored', async () => {
    const lost = new Error('the disk is full');
    const { pipeline, background } = setup(() => Promise.reject(lost));
    await expect(pipeline.ingest(['2026-10-21T03:00:00Z alice alert'], ctx)).resolves.toMatchObject(
      { accepted: 1, alertsCreated: 1 },
    );
    expect(background).toEqual([[lost, 'entity-directory']]);
  });
});
