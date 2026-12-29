/**
 * The example of README.md that makes a live alert arrive: twelve failed SSH sign-ins and one
 * that works, sent with curl to a server that runs. The README says what the answer reports,
 * `"alertsCreated":2`, and which two alerts they are, and no test sent those lines (promises
 * review). They are read here from the README itself, so the example cannot change without this
 * test, and what it promises is held to what the server answers.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ingestSummarySchema } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { repoRoot } from '../../src/paths.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const README = readFileSync(join(repoRoot, 'README.md'), 'utf8');

/** What the shell of the README writes: `seq`, and the two lines that `echo` prints. */
function linesOfTheReadme(ts: string): { lines: string[]; address: string; token: string } {
  const [, first, last] = /for i in \$\(seq (\d+) (\d+)\); do/.exec(README) ?? [];
  const [, failed] =
    /^\s+echo "(\$ts\.\$\{i\}0000\+00:00 [^"]+ Failed password [^"]+)"$/m.exec(README) ?? [];
  const [, accepted] =
    /^\s+echo "(\$ts\.990000\+00:00 [^"]+ Accepted password [^"]+)"$/m.exec(README) ?? [];
  const [, address] =
    /curl -sS -X POST 'http:\/\/localhost:8080(\/api\/ingest\?[^']+)'/.exec(README) ?? [];
  const [, token] =
    /-H 'Authorization: Bearer ([^']+)' -H 'Content-Type: text\/plain' --data-binary @-/.exec(
      README,
    ) ?? [];
  if (!first || !last || !failed || !accepted || !address || !token) {
    throw new Error('the example of the README is not as this test reads it: read it again');
  }
  const lines: string[] = [];
  for (let i = Number(first); i <= Number(last); i += 1) {
    lines.push(failed.replace('$ts', ts).replace('${i}', String(i)).replaceAll('$i', String(i)));
  }
  lines.push(accepted.replace('$ts', ts));
  return { lines, address, token };
}

describe('the live alert of the quick start of README.md', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());

  it('says what the answer reports: two alerts, the brute force and the sign-in after it', async () => {
    // `date -u +%Y-%m-%dT%H:%M:%S`, as somebody who pastes the command a minute after copying it.
    const ts = new Date(Date.now() - 60_000).toISOString().slice(0, 19);
    const { lines, address, token } = linesOfTheReadme(ts);
    expect(lines).toHaveLength(13);
    expect(README).toContain(
      'The answer reports `"alertsCreated":2`: the brute force (high) and the successful sign-in after it (critical) pop up as notifications.',
    );

    const res = await request(app)
      .post(address)
      .set('Authorization', `Bearer ${token}`)
      .type('text/plain')
      .send(`${lines.join('\n')}\n`)
      .expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({
      accepted: 13,
      rejected: 0,
      alertsCreated: 2,
    });

    const { rows } = await db.pool.query<{ level: string; rule_title: string }>(
      'SELECT level, rule_title FROM alerts ORDER BY level',
    );
    expect(rows).toEqual([
      { level: 'critical', rule_title: 'Successful SSH login after a brute force' },
      { level: 'high', rule_title: 'SSH brute force from a single source' },
    ]);
  });
});
