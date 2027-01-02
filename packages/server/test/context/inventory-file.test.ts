/** The inventory as a CSV file (S28, `src/context/inventory-file.ts`). */
import { MAX_ENTITY_NOTE_LENGTH, type InventoryProblem } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { inventoryFile, readInventory } from '../../src/context/inventory-file.js';
import type { InventoryEntry } from '../../src/db/entities.js';

const problems = (text: string) =>
  readInventory(text).problems.map(({ line, code, value }: InventoryProblem) => [
    line,
    code,
    value,
  ]);

describe('readInventory', () => {
  it('takes the titles in English or Spanish, in any order, and leaves other columns alone', () => {
    const english = 'name,kind,importance,owner,note\nweb-01,host,critical,Ana,The shop\n';
    const spanish =
      'Sede;Nota;Importancia;TIPO;Nombre;Responsable\nLima;The shop;Crítica;Equipo;web-01;Ana\n';
    const row = {
      kind: 'host',
      name: 'web-01',
      importance: 'critical',
      owner: 'Ana',
      note: 'The shop',
    };
    expect(readInventory(english)).toEqual({ rows: [row], problems: [] });
    expect(readInventory(spanish)).toEqual({ rows: [row], problems: [] });
  });

  it('takes a list of machines or of people, which says it in the title', () => {
    expect(readInventory('\ufeffHostname\tCriticidad\r\nDC-01\talta\r\nWS-7\t\r\n').rows).toEqual([
      { kind: 'host', name: 'DC-01', importance: 'high' },
      { kind: 'host', name: 'WS-7', importance: 'normal' },
    ]);
    expect(readInventory('usuario\nana\n\n  \nluis').rows).toEqual([
      { kind: 'user', name: 'ana' },
      { kind: 'user', name: 'luis' },
    ]);
    expect(readInventory('ip,nota\n2001:DB8::0:7,VPN\n').rows).toEqual([
      { kind: 'address', name: '2001:db8::7', note: 'VPN' },
    ]);
  });

  it('changes nothing for a column that is not there, and clears what is empty', () => {
    expect(readInventory('host,owner\nweb-01,\n').rows).toEqual([
      { kind: 'host', name: 'web-01', owner: null },
    ]);
  });

  it('reads quotes, with separators, lines and quotes inside of them', () => {
    const text = 'host,note\n"web-01","the ""old"" one,\nuntil May"\nweb-02,5" disk\n';
    expect(readInventory(text).rows).toEqual([
      { kind: 'host', name: 'web-01', note: 'the "old" one,\nuntil May' },
      { kind: 'host', name: 'web-02', note: '5" disk' },
    ]);
    // The line of a problem counts the lines that are inside of a quote.
    expect(problems('host,note\n"a","1\n2\n3"\n,x\n')).toEqual([[5, 'no-name', '']]);
  });

  it('says what is wrong with each row, and goes on with the others', () => {
    const text = [
      'kind,name,importance,note',
      'host,web-01,critical,',
      'printer,hp-1,low,',
      'user,,low,',
      'address,10.0.0.300,low,',
      'user,root,high,',
      'host,web-02,urgent,',
      `host,web-03,low,${'x'.repeat(MAX_ENTITY_NOTE_LENGTH + 1)}`,
      `host,${'h'.repeat(600)},low,`,
      'host,web-04,low,a\u0000b',
      'HOST,WEB-01,low,',
      'user,web-01,low,',
    ].join('\n');
    const { rows } = readInventory(text);
    expect(rows.map(({ kind, name }) => `${kind} ${name}`)).toEqual(['host web-01', 'user web-01']);
    expect(problems(text)).toEqual([
      [3, 'kind', 'printer'],
      [4, 'no-name', ''],
      [5, 'address', '10.0.0.300'],
      [6, 'shared', 'root'],
      [7, 'importance', 'urgent'],
      [8, 'long', `${'x'.repeat(79)}…`],
      [9, 'long', `${'h'.repeat(79)}…`],
      [10, 'character', 'web-04'],
      [11, 'repeated', 'WEB-01'],
    ]);
  });

  it.each([
    ['', 1, 'no-titles'],
    ['web-01\nweb-02\n', 1, 'no-titles'],
    ['name,importance\nweb-01,high\n', 1, 'no-titles'],
    ['\n\nfoo;bar\n1;2', 3, 'no-titles'],
    ['host,note\nweb-01,"never closed\nweb-02,x\n', 2, 'quote'],
  ])('cannot use %j', (text, line, code) => {
    const { rows, problems } = readInventory(text);
    expect(rows).toEqual([]);
    expect(problems).toMatchObject([{ line, code }]);
  });

  it('takes a second for two million characters made to be slow', () => {
    const began = performance.now();
    for (const text of [
      `host\n${'"'.repeat(1_999_990)}`,
      `host${','.repeat(1_999_000)}\nx`,
      `host\n${',\n'.repeat(900_000)}`,
      `host\n${'a\n'.repeat(900_000)}`,
    ]) {
      readInventory(text);
    }
    // A guard against something quadratic, and not a measure: it takes a tenth of this.
    expect(performance.now() - began).toBeLessThan(30_000);
  });

  it('takes no longer for quotes inside of a cell that has something before them', () => {
    // Each quote looked at the whole cell before it: two million characters took four minutes,
    // in which the server did nothing else.
    const began = performance.now();
    const read = readInventory(`host,note\nweb-01,${'a"'.repeat(999_990)}\n`);
    expect(read.problems).toMatchObject([{ line: 2, code: 'long' }]);
    for (const text of [
      `host,note\nweb-01,${' "" '.repeat(499_990)}\n`,
      `host,note\nweb-01,"${'""'.repeat(499_990)}"${'"x'.repeat(499_990)}\n`,
    ]) {
      readInventory(text);
    }
    // The same guard: it takes a hundredth of this.
    expect(performance.now() - began).toBeLessThan(30_000);
  });
});

describe('inventoryFile', () => {
  const entry = (overrides: Partial<InventoryEntry>): InventoryEntry => ({
    kind: 'host',
    name: 'web-01',
    importance: 'normal',
    owner: null,
    note: null,
    knownSince: null,
    lastSeen: null,
    ...overrides,
  });

  it('is read back as it was, also what a spreadsheet would run', () => {
    const entries = [
      entry({ importance: 'critical', owner: 'Ana, of "Systems"', note: 'one\ntwo' }),
      entry({ kind: 'user', name: 'DOMAIN\\ana', note: '=HYPERLINK("http://x")' }),
      entry({ kind: 'user', name: '@ana', note: "'quoted" }),
      entry({ kind: 'user', name: "o'neil", note: "a;=1+1; '=x;\t-2" }),
      entry({ kind: 'address', name: '10.0.0.1', knownSince: new Date(0), lastSeen: new Date(0) }),
    ];
    const file = inventoryFile(entries);
    expect(file).not.toMatch(/(?:^|[",;\t\n])[=+@]/);
    const { rows, problems } = readInventory(file);
    expect(problems).toEqual([]);
    expect(rows).toEqual(
      entries.map(({ kind, name, importance, owner, note }) => ({
        kind,
        name,
        importance,
        owner,
        note,
      })),
    );
  });

  // The inventory has accounts that are called like those of every machine: one that somebody
  // made on a Linux and called `support$` (S91), or `sshd_1` (after-0.4.4 review, R03). Nothing
  // can be said of them yet, and their row stopped the whole file that the inventory itself gave.
  it('is taken back when the inventory has an account called like those of every machine', () => {
    const seen = { knownSince: new Date(0), lastSeen: new Date(0) };
    const entries = [
      entry({ owner: 'Ana' }),
      entry({ kind: 'user', name: 'support$', ...seen }),
      entry({ kind: 'user', name: 'sshd_1', ...seen }),
      entry({ kind: 'user', name: 'ana', note: 'the owner of the shop', ...seen }),
    ];
    const { rows, problems } = readInventory(inventoryFile(entries));
    expect(problems).toEqual([]);
    // What the file says of the others goes in, and of those two it says nothing.
    expect(rows.map(({ kind, name }) => `${kind} ${name}`)).toEqual(['host web-01', 'user ana']);
  });

  it('still refuses what somebody says of an account of every machine', () => {
    const said = ['user,support$,high,,', 'user,sshd_1,,Ana,', 'user,root,,,of everybody'];
    for (const row of said) {
      const { rows, problems } = readInventory(`kind,name,importance,owner,note\n${row}\n`);
      expect(rows).toEqual([]);
      expect(problems).toMatchObject([{ line: 2, code: 'shared' }]);
    }
    // A wrong importance is something said too.
    expect(readInventory('user,importance\nroot,urgent\n').problems).toMatchObject([
      { code: 'shared' },
    ]);
  });
});
