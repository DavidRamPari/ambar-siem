/** What a rule alerts of, in a sentence (S54): `GET /api/playbooks/in-short` and its titles. */
import {
  inShortResponseSchema,
  MAX_IN_SHORT_LENGTH,
  TITLED_IN_SPANISH,
  titleIn,
} from '@centinela/shared';
import { readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { firstSentence } from '../../src/content/in-short.js';
import { readContentPack } from '../../src/content/pack.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { MONITORS } from '../../src/monitors/index.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { RULES } from '../helpers/seed.js';

const ROOT = resolve(import.meta.dirname, '../../../..');
const CONTENT = resolve(ROOT, 'content');

describe('the first sentence of a summary', () => {
  it.each([
    ['One thing ran. Then another.', 'One thing ran.'],
    ['`rundll32.exe` ran a file. It is odd.', 'rundll32.exe ran a file.'],
    ['Se leyó una clave (p. ej. la versión 1.2) del registro. Es raro.', 'Se leyó una clave (p. ej. la versión 1.2) del registro.'],
    ['A tool, e.g. PsExec, ran on a host. Look at it.', 'A tool, e.g. PsExec, ran on a host.'],
    ['¿Quién fue? «Nadie» lo sabe.', '¿Quién fue?'],
    ['No full stop at all', 'No full stop at all'],
    ['Two  spaces\nand a line. End.', 'Two spaces and a line.'],
  ])('of «%s»', (summary, sentence) => {
    expect(firstSentence(summary)).toBe(sentence);
  });

  it('is cut at a word when it is too long', () => {
    const cut = firstSentence(`${'palabra '.repeat(100)}fin.`);
    expect(cut.length).toBeLessThanOrEqual(MAX_IN_SHORT_LENGTH);
    expect(cut).toMatch(/ palabra…$/);
  });

  it('says something whole for every playbook, in both languages', () => {
    const pack = readContentPack(CONTENT);
    const odd: string[] = [];
    for (const folder of ['sigma', 'centinela']) {
      for (const file of readdirSync(resolve(CONTENT, folder))) {
        const stored = pack.get(file.replace(/\.json$/, ''));
        for (const { summary } of stored ? Object.values(stored.playbooks) : []) {
          const sentence = firstSentence(summary);
          // It ends as a sentence does, and not in the middle of a shortened word.
          if (!/[.!?]$/.test(sentence) || /\b(?:ej|e\.g|i\.e|vs)\.$/.test(sentence)) odd.push(sentence);
        }
      }
    }
    expect(odd).toEqual([]);
  });
});

describe('GET /api/playbooks/in-short', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());

  it('has a sentence for each rule that has a playbook, in the language that is asked for', async () => {
    const rules = [RULES.suspiciousAgent.id, 'ffffffff-ffff-4fff-8fff-ffffffffffff'].join(',');
    const read = async (lang: string) =>
      inShortResponseSchema.parse(
        (await request(app).get('/api/playbooks/in-short').query({ lang, rules }).expect(200)).body,
      ).items;
    const [en, es] = [await read('en'), await read('es')];
    expect(en.map(({ ruleId }) => ruleId)).toEqual([RULES.suspiciousAgent.id]);
    expect(es.map(({ ruleId }) => ruleId)).toEqual([RULES.suspiciousAgent.id]);
    expect(en[0]?.text).not.toBe(es[0]?.text);
  });

  it.each([
    ['no rule', {}],
    ['a language that there is not', { lang: 'fr', rules: RULES.suspiciousAgent.id }],
    ['more than a hundred', { rules: Array.from({ length: 101 }, (_, i) => `r${i}`).join(',') }],
  ])('refuses %s', async (_name, query) => {
    await request(app).get('/api/playbooks/in-short').query(query).expect(400);
  });
});

describe('the titles in Spanish of what is of Ámbar', () => {
  it('are the ones of its rules and its monitors, and no others', () => {
    const own = loadRuleSet(resolve(ROOT, 'rules'))
      .rules.filter(({ meta }) => meta.origin === 'centinela')
      .map(({ meta }) => meta.id);
    expect([...TITLED_IN_SPANISH].sort()).toEqual([...own, ...MONITORS.map(({ id }) => id)].sort());
    for (const { id, title } of MONITORS) {
      expect(titleIn('es', { ruleId: id, title: title.en })).toBe(title.es);
    }
  });

  it('are only for whoever reads in Spanish, and leave the others as they are', () => {
    const bruteforce = { ruleId: RULES.bruteforce.id.toUpperCase(), title: 'SSH brute force' };
    expect(titleIn('es', bruteforce)).toBe('Fuerza bruta por SSH desde una dirección');
    expect(titleIn('en', bruteforce)).toBe('SSH brute force');
    for (const ruleId of [RULES.suspiciousAgent.id, 'constructor', '__proto__']) {
      expect(titleIn('es', { ruleId, title: 'As it is' })).toBe('As it is');
    }
  });
});
