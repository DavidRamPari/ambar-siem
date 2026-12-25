/**
 * The file of evidence of a case (S35, ARCHITECTURE §7.5): one event on each line, written as in
 * the files of the archive (§8.8), so the same events are always the same bytes and their
 * SHA-256 tells a copy from one that somebody changed.
 */
import { createHash } from 'node:crypto';
import type { Evidence } from '@centinela/shared';
import { readKept, type KeptEvent } from '../db/evidence.js';
import type { RunSearch } from '../db/search-reader.js';

/** Events read at a time. Each piece is a search of its own, so none keeps a turn for long. */
const PAGE = 500;

/** An event is not where it was a moment ago: the file would not be what was said of it. */
export class EvidenceChanged extends Error {
  constructor() {
    super('the evidence changed while it was being read');
    this.name = 'EvidenceChanged';
  }
}

/** The file, in pieces. */
export async function* writeEvidence(
  run: RunSearch,
  kept: readonly KeptEvent[],
): AsyncGenerator<string> {
  for (let from = 0; from < kept.length; from += PAGE) {
    const page = kept.slice(from, from + PAGE);
    const events = await run((db) => readKept(db, page));
    if (events.length !== page.length) throw new EvidenceChanged();
    yield events.map((event) => `${JSON.stringify(event)}\n`).join('');
  }
}

/** Reads the file once, without keeping it, to say what it is. */
export async function describeEvidence(
  run: RunSearch,
  { kept, missing }: { kept: readonly KeptEvent[]; missing: number },
): Promise<Evidence> {
  const hash = createHash('sha256');
  let bytes = 0;
  for await (const piece of writeEvidence(run, kept)) {
    hash.update(piece);
    bytes += Buffer.byteLength(piece);
  }
  return { events: kept.length, bytes, sha256: hash.digest('hex'), missing };
}
