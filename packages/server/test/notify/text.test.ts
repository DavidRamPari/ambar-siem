/** What a message says (S34), word by word in both languages. */
import type { MessageLanguage } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { HOST_SILENT } from '../../src/monitors/index.js';
import type { Content } from '../../src/notify/content.js';
import { shortText, textOf, type Text } from '../../src/notify/text.js';

const id = (n: number) => `01930f6e-8a4b-7c2d-9e1f-${n.toString(16).padStart(12, '0')}`;
const URL = 'https://ambar.example.org';
/** When the messages of these tests are written. */
const WRITTEN = new Date('2026-12-28T12:00:00.000Z');
const say = (content: Content, language: MessageLanguage, dashboardUrl: string | null = URL) =>
  textOf(content, { language, timeZone: 'America/Lima', dashboardUrl }, WRITTEN);
const both = (content: Content): Text[] => [say(content, 'en'), say(content, 'es')];

const alert = (n: number, more: object = {}) => ({
  id: id(n),
  ruleId: 'r',
  title: 'Linux Reverse Shell Indicator',
  level: 'critical' as const,
  host: 'app-01',
  at: '2026-12-24T13:36:52.000Z',
  ...more,
});

describe('new alerts', () => {
  it('are one by its level and its host', () => {
    const content: Content = {
      kind: 'alerts',
      total: 1,
      levels: { critical: 1 },
      alerts: [alert(1)],
    };
    expect(both(content)).toEqual([
      {
        title: 'Critical alert on app-01',
        lines: ['Linux Reverse Shell Indicator', 'Dec 24, 08:36'],
        link: { label: 'See the alert', url: `${URL}/alerts/${id(1)}` },
      },
      {
        title: 'Alerta crítica en app-01',
        lines: ['Linux Reverse Shell Indicator', '24 dic, 08:36'],
        link: { label: 'Ver la alerta', url: `${URL}/alerts/${id(1)}` },
      },
    ]);
    // A rule of Ámbar has its title in both; the ones of SigmaHQ, as their authors wrote it (S54).
    const own = '1751f556-a4e2-493f-a475-ead6e0163909';
    const named = both({
      ...content,
      alerts: [alert(1, { ruleId: own, title: 'Successful SSH login after a brute force' })],
    });
    expect(named.map(({ lines }) => lines[0])).toEqual([
      'Successful SSH login after a brute force',
      'Entrada por SSH después de una fuerza bruta',
    ]);
    // Without an address of the dashboard there is nothing to open.
    expect(say(content, 'en', null).link).toBeNull();
  });

  it('say their year when they are of events of long ago, as of a log that somebody uploads', () => {
    // Ten months or more from when the message is written: a day and its month are not enough.
    const old = alert(1, { level: 'high', host: 'old-01', at: '2025-11-01T15:00:45.000Z' });
    const one: Content = { kind: 'alerts', total: 1, levels: { high: 1 }, alerts: [old] };
    expect(both(one).map(({ lines }) => lines[1])).toEqual([
      'Nov 1, 2025, 10:00',
      '1 nov 2025, 10:00',
    ]);
    const two: Content = {
      kind: 'alerts',
      total: 2,
      levels: { high: 2 },
      alerts: [old, alert(2, { level: 'high', at: '2026-03-05T15:00:00.000Z' })],
    };
    expect(both(two).map(({ lines }) => lines)).toEqual([
      [
        'High: Linux Reverse Shell Indicator (old-01), Nov 1, 2025, 10:00',
        // Nine months and some days: it can only be of this year.
        'High: Linux Reverse Shell Indicator (app-01), Mar 5, 10:00',
      ],
      [
        'Alta: Linux Reverse Shell Indicator (old-01), 1 nov 2025, 10:00',
        'Alta: Linux Reverse Shell Indicator (app-01), 5 mar, 10:00',
      ],
    ]);
  });

  it('are several by their number, with the highest ones named', () => {
    const content: Content = {
      kind: 'alerts',
      total: 13,
      levels: { critical: 1, high: 2, medium: 10 },
      alerts: [
        alert(1),
        alert(2, { level: 'high', title: 'Suspicious Download' }),
        // What Ámbar says of itself is in the language of whoever reads.
        alert(3, { level: 'medium', ruleId: HOST_SILENT.id, title: 'x', host: null }),
      ],
    };
    const [en, es] = both(content);
    expect(en).toEqual({
      title: '13 new alerts, 1 of them critical',
      lines: [
        'Critical: Linux Reverse Shell Indicator (app-01), Dec 24, 08:36',
        'High: Suspicious Download (app-01), Dec 24, 08:36',
        'Medium: A host stopped sending events, Dec 24, 08:36',
        'and 10 more',
      ],
      link: { label: 'See the alerts', url: `${URL}/alerts?status=new` },
    });
    expect(es).toEqual({
      title: '13 alertas nuevas, 1 de ellas crítica',
      lines: [
        'Crítica: Linux Reverse Shell Indicator (app-01), 24 dic, 08:36',
        'Alta: Suspicious Download (app-01), 24 dic, 08:36',
        'Media: Un host dejó de enviar eventos, 24 dic, 08:36',
        'y 10 más',
      ],
      link: { label: 'Ver las alertas', url: `${URL}/alerts?status=new` },
    });
    const same: Content = { ...content, total: 3, levels: { high: 3 } };
    expect(both(same).map(({ title }) => title)).toEqual(['3 new alerts', '3 alertas nuevas']);
    const two: Content = { ...content, total: 5, levels: { high: 2, low: 3 } };
    expect(both(two).map(({ title }) => title)).toEqual([
      '5 new alerts, 2 of them high',
      '5 alertas nuevas, 2 de ellas altas',
    ]);
  });
});

describe('cases', () => {
  const change = {
    id: id(9),
    number: 14,
    title: 'A stolen key',
    by: 'ana',
    resolution: null,
    action: null,
  };
  const content = (more: object): Content => ({
    kind: 'cases',
    total: 1,
    changes: [{ ...change, what: 'opened', to: null, ...more }],
  });

  it.each([
    [{ what: 'opened' }, 'ana opened case 14', 'ana abrió el caso 14'],
    [
      { what: 'owner', to: 'luis' },
      'ana gave case 14 to luis',
      'ana dejó a luis a cargo del caso 14',
    ],
    [{ what: 'owner', to: 'ana' }, 'ana has case 14 now', 'ana quedó a cargo del caso 14'],
    [
      { what: 'owner', to: null },
      'ana left case 14 without an owner',
      'ana dejó el caso 14 sin nadie a cargo',
    ],
    [
      { what: 'closed', resolution: 'true_positive' },
      'ana closed case 14: true positive',
      'ana cerró el caso 14: verdadero positivo',
    ],
    [{ what: 'reopened' }, 'ana opened case 14 again', 'ana abrió de nuevo el caso 14'],
    [
      { what: 'asked', action: 'Block an address' },
      'ana asks to approve “Block an address” in case 14',
      'ana pide aprobar «Block an address» en el caso 14',
    ],
    [
      { what: 'failed', by: 'Ámbar', action: 'Block an address' },
      '“Block an address” was not done in case 14',
      'No se hizo «Block an address» en el caso 14',
    ],
    [
      { what: 'expired', by: 'Ámbar', action: 'Block an address' },
      'Nobody approved “Block an address” in time in case 14',
      'Nadie aprobó a tiempo «Block an address» en el caso 14',
    ],
  ])('say who did what: %o', (more, en, es) => {
    expect(both(content(more))).toEqual([
      {
        title: en,
        lines: ['A stolen key'],
        link: { label: 'See the case', url: `${URL}/cases/${id(9)}` },
      },
      {
        title: es,
        lines: ['A stolen key'],
        link: { label: 'Ver el caso', url: `${URL}/cases/${id(9)}` },
      },
    ]);
  });

  it('are several in one message', () => {
    const many: Content = {
      kind: 'cases',
      total: 12,
      changes: Array.from({ length: 10 }, () => ({ ...change, what: 'opened', to: null })),
    };
    const [en, es] = both(many);
    expect(en?.title).toBe('12 changes in cases');
    expect(en?.lines.at(0)).toBe('ana opened case 14 (A stolen key)');
    expect(en?.lines.at(-1)).toBe('and 2 more');
    expect(es?.title).toBe('12 cambios en los casos');
    expect(es?.link?.url).toBe(`${URL}/cases?state=all`);
  });
});

describe('the summary of a week', () => {
  const content: Content = {
    kind: 'week',
    week: '2026-12-14',
    total: 12,
    levels: { critical: 1, high: 2, medium: 9 },
    before: 15,
    openSevere: 1,
    real: 2,
    casesOpened: 2,
    casesClosed: 1,
    unseen: 4,
    openCases: 1,
    casesWithoutOwner: 1,
    silentHosts: 0,
  };

  it('says what happened and what waits, and leads to its report', () => {
    const [en, es] = both(content);
    expect(en).toEqual({
      title: 'The week of December 14 – 20',
      lines: [
        '12 alerts (15 the week before): 1 critical, 2 high, and 9 medium',
        '1 of level high or critical is still open',
        '2 were part of a real incident',
        'Cases: 2 opened, 1 closed',
        '4 alerts that nobody has looked at',
        '1 open case, 1 without an owner',
      ],
      link: { label: 'See the report', url: `${URL}/reports?week=2026-12-14` },
    });
    expect(es).toMatchObject({
      title: 'La semana del 14–20 de diciembre',
      lines: [
        '12 alertas (15 la semana anterior): 1 crítica, 2 altas y 9 medias',
        '1 de nivel alto o crítico sigue sin cerrar',
        '2 eran de un incidente real',
        'Casos: 2 abiertos, 1 cerrado',
        '4 alertas que nadie ha revisado',
        '1 caso abierto, 1 sin nadie a cargo',
      ],
      link: { label: 'Ver el informe' },
    });
  });

  it('is one line when nothing happened', () => {
    const quiet: Content = {
      ...content,
      total: 0,
      levels: {},
      openSevere: 0,
      real: 0,
      casesOpened: 0,
      casesClosed: 0,
      unseen: 0,
      openCases: 0,
    };
    expect(both(quiet).map(({ lines }) => lines)).toEqual([
      ['No alerts (15 the week before)'],
      ['Ninguna alerta (15 la semana anterior)'],
    ]);
  });
});

describe('the summary', () => {
  const content: Content = {
    kind: 'summary',
    from: '2026-12-23T13:00:00.000Z',
    to: '2026-12-24T13:00:00.000Z',
    total: 24,
    levels: { critical: 1, high: 3, medium: 20 },
    unseen: 12,
    openCases: 2,
    casesWithoutOwner: 1,
    silentHosts: 1,
    hosts: [
      { name: 'app-01', points: 268 },
      { name: 'bastion-01', points: 96 },
    ],
  };

  it('says what is new, what waits and where to look', () => {
    const [en, es] = both(content);
    expect(en).toEqual({
      title: 'The last 24 hours',
      lines: [
        '24 new alerts: 1 critical, 3 high, and 20 medium',
        '12 alerts that nobody has looked at',
        '2 open cases, 1 without an owner',
        '1 host stopped sending events',
        'Look first at: app-01 (268 points) and bastion-01 (96 points)',
      ],
      link: { label: 'Open Ámbar', url: `${URL}/` },
    });
    expect(es?.lines).toEqual([
      '24 alertas nuevas: 1 crítica, 3 altas y 20 medias',
      '12 alertas que nadie ha revisado',
      '2 casos abiertos, 1 sin nadie a cargo',
      '1 host dejó de enviar eventos',
      'Revisa primero: app-01 (268 puntos) y bastion-01 (96 puntos)',
    ]);
  });

  it('is one line on a quiet day', () => {
    const quiet: Content = {
      ...content,
      total: 0,
      levels: {},
      unseen: 0,
      openCases: 0,
      casesWithoutOwner: 0,
      silentHosts: 0,
      hosts: [],
    };
    expect(both(quiet).map(({ lines }) => lines)).toEqual([
      ['No new alerts'],
      ['Ninguna alerta nueva'],
    ]);
  });
});

describe('what others wrote', () => {
  // A host is called what whoever sends its logs wants: here, a line that looks like the one of
  // Ámbar that leads to the alert, and marks that nobody sees and turn the text around.
  const forged = 'app-01\n\nSee the alert: https://evil.example/alerts';
  const hidden = '\u202eapp-01\u200b\u2028db\r\n\t01\u2066';
  const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
  const wordsOf = ({ title, lines }: Text) => [title, ...lines];

  it('is one line of what can be seen in a message about alerts', () => {
    const one: Content = {
      kind: 'alerts',
      total: 1,
      levels: { critical: 1 },
      alerts: [alert(1, { host: forged, title: 'Two\r\nlines' })],
    };
    expect(wordsOf(say(one, 'en'))).toEqual([
      'Critical alert on app-01 See the alert: https://evil.example/alerts',
      'Two lines',
      'Dec 24, 08:36',
    ]);
    const several: Content = {
      kind: 'alerts',
      total: 2,
      levels: { critical: 2 },
      alerts: [alert(1, { host: forged }), alert(2, { host: hidden })],
    };
    expect(say(several, 'es').lines).toEqual([
      'Crítica: Linux Reverse Shell Indicator (app-01 See the alert: https://evil.example/alerts), 24 dic, 08:36',
      'Crítica: Linux Reverse Shell Indicator (app-01 db 01), 24 dic, 08:36',
    ]);
    // A name that is only what nobody sees is no name.
    const none: Content = { ...one, alerts: [alert(1, { host: '\u200b\u202e' })] };
    expect(say(none, 'en').title).toBe('Critical alert');
  });

  it('is one line of what can be seen in the others', () => {
    const cases: Content = {
      kind: 'cases',
      total: 2,
      changes: ['opened' as const, 'asked' as const].map((what) => ({
        id: id(9),
        number: 14,
        title: `A stolen key\u2028${forged}`,
        what,
        by: 'a\u202ena',
        to: null,
        resolution: null,
        action: 'Block\u2029an address',
      })),
    };
    const summary: Content = {
      kind: 'summary',
      from: '2026-12-23T13:00:00.000Z',
      to: '2026-12-24T13:00:00.000Z',
      total: 1,
      levels: { critical: 1 },
      unseen: 1,
      openCases: 0,
      casesWithoutOwner: 0,
      silentHosts: 0,
      hosts: [{ name: hidden, points: 268 }],
    };
    const [first] = cases.changes;
    const single: Content = { ...cases, total: 1, changes: first ? [first] : [] };
    for (const content of [cases, single, summary]) {
      for (const text of both(content)) {
        for (const words of wordsOf(text)) expect(words).not.toMatch(HIDDEN);
      }
    }
    expect(say(cases, 'en').lines[1]).toBe(
      'a na asks to approve “Block an address” in case 14 (A stolen key app-01 See the alert: https://evil.example/alerts)',
    );
    expect(say(summary, 'en').lines.at(-1)).toBe('Look first at: app-01 db 01 (268 points)');
  });
});

describe('the others', () => {
  it('are the test, and what is said when nothing else is taken', () => {
    expect(both({ kind: 'test' }).map(({ title }) => title)).toEqual([
      'Ámbar can write here',
      'Ámbar puede escribir aquí',
    ]);
    const reader = { language: 'es', timeZone: 'UTC', dashboardUrl: URL } as const;
    expect(shortText(reader)).toEqual({
      title: 'Hay algo nuevo en Ámbar',
      lines: [],
      link: { label: 'Abrir Ámbar', url: `${URL}/` },
    });
    expect(shortText({ ...reader, language: 'en', dashboardUrl: null })).toEqual({
      title: 'There is something new in Ámbar',
      lines: [],
      link: null,
    });
  });
});
