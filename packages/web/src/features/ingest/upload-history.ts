/**
 * What was uploaded from this browser, in its localStorage: the last uploads that the page shows,
 * and what says that a file was uploaded before. Stored values are validated again when read.
 */
import { ingestSummarySchema, sourceTypeSchema } from '@centinela/shared';
import { useMemo, useSyncExternalStore } from 'react';
import { z } from 'zod';
import { readStorage, writeStorage } from '../../lib/storage';

export const UPLOAD_HISTORY_KEY = 'centinela.uploads';
/** More than the page shows, to recognize a file that is uploaded again. */
export const MAX_HISTORY = 100;

export const uploadRecordSchema = z.object({
  at: z.iso.datetime(),
  fileName: z.string().max(255),
  source: sourceTypeSchema,
  host: z.string().max(255),
  summary: ingestSummarySchema,
  /** Of how the file begins (`markOf`), since S72. */
  mark: z.string().max(16).optional(),
});
export type UploadRecord = z.infer<typeof uploadRecordSchema>;

function parseHistory(raw: string | null): UploadRecord[] {
  if (!raw) return [];
  try {
    const parsed = z.array(uploadRecordSchema).max(MAX_HISTORY).safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : [];
  } catch {
    return [];
  }
}

const listeners = new Set<() => void>();
const read = () => readStorage(UPLOAD_HISTORY_KEY);

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** The last one first. */
export function useUploadHistory(): UploadRecord[] {
  const raw = useSyncExternalStore(subscribe, read);
  return useMemo(() => parseHistory(raw), [raw]);
}

/** One that went on after it stopped is there once, with all that was sent of it. */
export function keepUpload(record: UploadRecord): void {
  const others = parseHistory(read()).filter(
    ({ at, fileName }) => at !== record.at || fileName !== record.fileName,
  );
  // Why its lines were refused is only said when it ends.
  const kept = { ...record, summary: { ...record.summary, rejections: [] } };
  writeStorage(UPLOAD_HISTORY_KEY, JSON.stringify([kept, ...others].slice(0, MAX_HISTORY)));
  for (const listener of listeners) listener();
}
