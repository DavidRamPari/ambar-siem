/**
 * Captures (S14, PLAN phase 1 rule 5): every capture listed in `scripts/captures/
 * captures.json` goes to the ingest endpoint exactly as the configuration of its host says
 * (the URI, the header, gzip NDJSON with `ack=stored`), becomes stored events and raises
 * the alerts it should. Captures are public, and so are the recorded lines that the parser
 * tests read: every address, SID, e-mail address, SSH key fingerprint and identifier of a
 * machine in them must be a placeholder.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import {
  SHIPPER_SYSTEMS,
  WINDOWS_CHANNELS,
  hostCreatedSchema,
  ingestSummarySchema,
  sourceTypeSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { repoRoot } from '../../src/paths.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const CAPTURES_DIR = join(repoRoot, 'scripts/captures');
const RECORDED_DIR = join(repoRoot, 'packages/server/test/parsers/recorded');

const manifestSchema = z.strictObject({
  captures: z.array(
    z.strictObject({
      file: z.string().regex(/^[a-z0-9-]+\/[a-z0-9.-]+\.ndjson$/),
      /** False for a sample built from the shipper's documentation, until David records one. */
      recorded: z.boolean(),
      about: z.string().min(1),
      system: z.enum(SHIPPER_SYSTEMS),
      source: sourceTypeSchema,
      host: z.string().regex(/^[A-Za-z0-9._-]+$/),
      expect: z.strictObject({
        accepted: z.number().int().nonnegative(),
        rejected: z.number().int().nonnegative(),
        /** Titles of the alerts it raises, sorted. */
        alerts: z.array(z.string()),
      }),
    }),
  ),
});

const manifest = manifestSchema.parse(
  JSON.parse(readFileSync(join(CAPTURES_DIR, 'captures.json'), 'utf8')),
);

const configSchema = z.object({
  pipeline: z.object({
    outputs: z.array(z.object({ match: z.string(), uri: z.string(), header: z.string() })),
  }),
});

function linesOf(file: string): string[] {
  return readFileSync(join(CAPTURES_DIR, file), 'utf8')
    .split('\n')
    .filter((line) => line !== '');
}

describe('captures through the ingest endpoint', () => {
  let db: TestDatabase;

  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('lists at least one capture for each system', () => {
    expect(new Set(manifest.captures.map((c) => c.system))).toEqual(new Set(SHIPPER_SYSTEMS));
  });

  it.each(manifest.captures.map((capture) => [capture.file, capture] as const))(
    '%s',
    async (_file, capture) => {
      for (const table of ['alert_events', 'alerts', 'events', 'ingest_streams', 'hosts']) {
        await db.pool.query(`DELETE FROM ${table}`);
      }
      // A new app per capture: each starts with an empty detector.
      const { app, deps } = createTestApp({ pool: db.pool });
      const created = hostCreatedSchema.parse(
        (
          await request(app)
            .post('/api/hosts')
            .send({
              name: capture.host,
              system: capture.system,
              sources: [capture.source],
              ...(capture.system === 'windows' ? { channels: [...WINDOWS_CHANNELS] } : {}),
              serverUrl: 'https://siem.example.org',
            })
            .expect(201)
        ).body,
      );
      const output = configSchema
        .parse(parse(created.config.text))
        .pipeline.outputs.find((o) => o.match === `centinela.${capture.source}`);
      if (!output) throw new Error(`no output for ${capture.source}`);
      const separator = output.header.indexOf(' ');
      const lines = linesOf(capture.file);
      const res = await request(app)
        .post(output.uri)
        .set(output.header.slice(0, separator), output.header.slice(separator + 1))
        .set('Content-Type', 'application/x-ndjson')
        .set('Content-Encoding', 'gzip')
        .send(gzipSync(lines.map((line) => `${line}\n`).join('')))
        .expect(200);
      const summary = ingestSummarySchema.parse(res.body);
      expect({ accepted: summary.accepted, rejected: summary.rejected }).toEqual({
        accepted: capture.expect.accepted,
        rejected: capture.expect.rejected,
      });

      await deps.pipeline.drain();
      const { rows: events } = await db.pool.query<{ count: string }>(
        'SELECT count(*) AS count FROM events',
      );
      expect(Number(events[0]?.count)).toBe(capture.expect.accepted);
      const { rows } = await db.pool.query<{ rule_title: string }>(
        'SELECT DISTINCT rule_title FROM alerts',
      );
      // Sorted here: PostgreSQL sorts by the language of the machine, and "SSH" comes before
      // "Shell" in some and after it in others.
      expect(rows.map((row) => row.rule_title).sort()).toEqual(capture.expect.alerts);
    },
  );
});

describe('captures are sanitized', () => {
  const files = [
    ...manifest.captures.map((capture) => join(CAPTURES_DIR, capture.file)),
    ...readdirSync(RECORDED_DIR).map((file) => join(RECORDED_DIR, file)),
  ];
  const text = files.map((file) => readFileSync(file, 'utf8')).join('\n');

  it('hold only documentation, private or loopback IPv4 addresses', () => {
    // As the sanitizer reads them: also before a dot that ends a sentence or a name.
    for (const [ip] of text.matchAll(/(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)/g)) {
      expect(ip).toMatch(/^(?:203\.0\.113|198\.51\.100|192\.0\.2|10\.10|198\.1[89]|127|0\.0\.0)\./);
    }
  });

  it('hold only placeholder or well-known SIDs, and no e-mail address outside example.com', () => {
    for (const [sid] of text.matchAll(/S-1-5-21-[\d-]+/g)) {
      expect(sid).toMatch(/^S-1-5-21-1000000000-1000000000-100000000\d/);
    }
    // Entra ID accounts: the four numbers are the account's object id.
    for (const [sid] of text.matchAll(/S-1-12-1-[\d-]+/g)) {
      expect(sid).toMatch(/^S-1-12-1-1000000000-1000000000-1000000000-100000000\d$/);
    }
    for (const [email] of text.matchAll(/[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}/g)) {
      expect(email).toMatch(/@example\.com$/);
    }
  });

  it('hold only placeholder SSH key fingerprints', () => {
    // A fingerprint names a key, and a key published with an account gives the same one.
    for (const [fingerprint] of text.matchAll(/SHA256:[A-Za-z0-9+/]{20,}/g)) {
      expect(fingerprint).toMatch(/^SHA256:fingerprint\d{32}$/);
    }
    for (const [fingerprint] of text.matchAll(/[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){15,}/g)) {
      expect(fingerprint).toMatch(/^(?:00:){14}[0-9a-f]{2}:[0-9a-f]{2}$/);
    }
  });

  it("hold only placeholders for the journal's machine and boot identifiers (S15-R02)", () => {
    // machine-id(5) asks to keep the machine ID out of untrusted hands; a capture of the
    // journal carries it in every entry, and the boot's in the cursor too.
    const ids =
      /"_{0,2}(?:MACHINE_ID|BOOT_ID|SEQNUM_ID|machine_id|boot_id|seqnum_id)"\s*:\s*"([^"]*)"/g;
    for (const [, id] of text.matchAll(ids)) expect(id).toMatch(/^0{24}[0-9a-f]{8}$/);
    for (const [, id] of text.matchAll(/[;"][sb]=([0-9A-Fa-f]{32})(?=[;"])/g)) {
      expect(id).toMatch(/^0{24}[0-9a-f]{8}$/);
    }
  });

  it("hold only placeholders for the machine's part of Sysmon's GUIDs (S15b)", () => {
    // On Linux it is the start of the machine ID, and it is in every event.
    const guids = text.matchAll(/Guid\\?">\{([0-9A-Fa-f]{8})-/gi);
    const parts = new Set([...guids].map(([, part]) => part));
    expect(parts).toEqual(new Set(['00000000', '00000001']));
  });

  it('name hosts and users only with placeholders', () => {
    for (const capture of manifest.captures) expect(capture.host).toMatch(/^host\d{2}$/);
    // The rest are names that every Linux has or that anybody tries: they say nothing.
    const name = /^(?:root|admin|www-data|nobody|user\d{2})$/;
    for (const pattern of [
      /\b(?:Failed|Accepted) \w+ for (?:invalid user )?([\w.-]+)/g,
      /\bInvalid user ([\w.-]+)/g,
      /\bfor user ([\w.-]+)/g,
      /\bsudo: +(\S+) : /g,
      /\bUSER=([\w.-]+)/g,
      /<Data Name=\\?"(?:User|ParentUser|SourceUser|TargetUser)\\?">([^<]+)</g,
      /\/home\/([\w.-]+)/g,
    ]) {
      const names = new Set([...text.matchAll(pattern)].map(([, user]) => user));
      expect(names.size, String(pattern)).toBeGreaterThan(0);
      for (const user of names) if (user !== '-') expect(user).toMatch(name);
    }
  });
});
