/**
 * Every answer that the server gives for a line that it refuses has its words for a page, in both
 * languages (S59). The answers are read in the code that gives them, so a new one needs its own.
 */
import { REFUSAL_KEYS, refusalOf } from '@centinela/shared';
import { globSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { eventRefusedReason } from '../../src/pipeline/orchestrator.js';

const SRC = resolve(import.meta.dirname, '../../src');
const files = [
  'ingest/body.ts',
  'pipeline/orchestrator.ts',
  ...globSync('parsers/**/*.ts', { cwd: SRC }),
];
/** `reject('…')`, `reason: '…'`, `X_REASON = '…'` and what a reader returns instead of a line. */
const ANSWER =
  /(?:\breject\(\s*|\breason: |_REASON =\s*|\breturn |\? )(?:'([^'\n]* [^'\n]*)'|`(not a [^`]*)`)/g;
/** Of the XML, where the beginning is added to each one. */
const OF_XML = /fail\('([^']+)'\)|super\(`\$\{PREFIX\}([^`]+)`\)/g;

const given = new Set<string>();
for (const file of files) {
  const text = readFileSync(resolve(SRC, file), 'utf8').replaceAll(/^\s*(?:\*|\/\/|\/\*).*$/gm, '');
  for (const [, plain, template] of text.matchAll(ANSWER)) {
    if (plain !== undefined) given.add(plain);
    else
      for (const log of ['Windows', 'Sysmon']) given.add((template ?? '').replace('${label}', log));
  }
  for (const [, reason, ending] of text.matchAll(OF_XML)) {
    given.add(`invalid Sysmon XML: ${reason ?? ending ?? ''}`);
  }
}

describe('the answers for a line that is refused', () => {
  it('are all known, and no other one is', () => {
    const keyOf = [...given].map((reason) => [reason, refusalOf(reason)?.key] as const);
    expect(keyOf.filter(([, key]) => key === undefined)).toEqual([]);
    const known = new Set<string | undefined>(keyOf.map(([, key]) => key));
    // The one of the database that says what it was is put together from its class.
    expect(REFUSAL_KEYS.filter((key) => !known.has(key))).toEqual(['databaseBecause']);
    const tooLong = eventRefusedReason({ severity: 'ERROR', code: '22001' });
    expect(refusalOf(tooLong)).toEqual({
      key: 'databaseBecause',
      detail: 'data exception (SQLSTATE 22001)',
    });
    expect(refusalOf(eventRefusedReason(new Error('x')))?.key).toBe('database');
  });

  it('say what was wrong where the format has a word for it', () => {
    expect(refusalOf('invalid Sysmon XML: comment not allowed')).toEqual({
      key: 'sysmonXml',
      detail: 'comment not allowed',
    });
    expect(refusalOf('not a Windows event (EventID missing or invalid)')).toEqual({
      key: 'windows',
      detail: 'EventID missing or invalid',
    });
    for (const reason of ['', 'constructor', 'something else']) {
      expect(refusalOf(reason)).toBeUndefined();
    }
  });
});
