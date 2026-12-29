/**
 * A message in words (S34), in English or in Spanish: a title, some lines and a link. Each kind
 * of destination draws them its own way, always as plain text, because the names of hosts and
 * the titles of cases are written by others.
 */
import {
  LEVELS,
  addDays,
  titleIn,
  type CaseResolution,
  type Level,
  type MessageLanguage,
} from '@centinela/shared';
import { monitorMeta } from '../monitors/index.js';
import { MAX_NAMED, type Content, type LevelCounts } from './content.js';

export interface Text {
  title: string;
  lines: string[];
  link: { label: string; url: string } | null;
}

export interface Reader {
  language: MessageLanguage;
  timeZone: string;
  /** The address of the dashboard, without a slash at the end; null for messages without links. */
  dashboardUrl: string | null;
}

/**
 * Ten months. From then on a day and its month can be of this year or of another, so the time of
 * an alert says its year, as the lists of the dashboard do (S73-08; before-next review, R10).
 */
const NEEDS_ITS_YEAR_MS = 300 * 86_400_000;

type Counted = Extract<Content, { kind: 'summary' }>;
type Week = Extract<Content, { kind: 'week' }>;
type Change = Extract<Content, { kind: 'cases' }>['changes'][number];

/** On each side of a name that others wrote, until the text is given to its destination. */
const OPEN = '\ue000';
const CLOSE = '\ue001';
/** What breaks a line, or is not seen: controls, marks of format and of direction, separators. */
const NOT_SEEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\ue000\ue001]+/gu;

/**
 * A name that others wrote, as one line of what can be seen. A host is called what whoever sends
 * its logs wants: with a line break in it the message has a line that looks like one of Ámbar,
 * such as the one that leads to the alert, and a mark of direction turns around what comes after.
 */
const oneLine = (name: string): string => name.replace(NOT_SEEN, ' ').trim();

/** The same with its marks. A name that is only what nobody sees is no name. */
function named(name: string): string {
  const line = oneLine(name);
  return line === '' ? '' : `${OPEN}${line}${CLOSE}`;
}

interface Words {
  locale: string;
  level: Record<Level, string>;
  /** For several alerts: «3 críticas». */
  levels: Record<Level, string>;
  resolution: Record<CaseResolution, string>;
  alertOn: (level: Level, host: string | null) => string;
  newAlerts: (total: number) => string;
  /** The highest of them, when it is not all of them. */
  ofThem: (count: number, level: Level) => string;
  more: (count: number) => string;
  changed: (change: Change) => string;
  changes: (total: number) => string;
  summary: string;
  /** Of these days: «14–20 de diciembre». */
  week: (days: string) => string;
  weekAlerts: (total: number, before: number) => string;
  openSevere: (count: number) => string;
  real: (count: number) => string;
  casesOf: (opened: number, closed: number) => string;
  quiet: string;
  unseen: (count: number) => string;
  openCases: (open: number, withoutOwner: number) => string;
  silent: (count: number) => string;
  lookFirst: string;
  points: (points: number) => string;
  something: string;
  test: { title: string; line: string };
  open: Record<'alert' | 'alerts' | 'case' | 'cases' | 'report' | 'dashboard', string>;
}

const EN: Words = {
  locale: 'en-US',
  level: {
    informational: 'Informational',
    low: 'Low',
    medium: 'Medium',
    high: 'High',
    critical: 'Critical',
  },
  levels: {
    informational: 'informational',
    low: 'low',
    medium: 'medium',
    high: 'high',
    critical: 'critical',
  },
  resolution: {
    true_positive: 'true positive',
    false_positive: 'false positive',
    benign: 'benign',
    mistake: 'opened by mistake',
  },
  alertOn: (level, host) => `${EN.level[level]} alert${host === null ? '' : ` on ${host}`}`,
  newAlerts: (total) => `${total} new alerts`,
  ofThem: (count, level) => `${count} of them ${EN.levels[level]}`,
  more: (count) => `and ${count} more`,
  changed: ({ number, what, by, to, resolution, action }) =>
    ({
      opened: `${by} opened case ${number}`,
      owner:
        to === null
          ? `${by} left case ${number} without an owner`
          : to === by
            ? `${by} has case ${number} now`
            : `${by} gave case ${number} to ${to}`,
      closed: `${by} closed case ${number}${resolution === null ? '' : `: ${EN.resolution[resolution]}`}`,
      reopened: `${by} opened case ${number} again`,
      asked: `${by} asks to approve “${action ?? ''}” in case ${number}`,
      failed: `“${action ?? ''}” was not done in case ${number}`,
      expired: `Nobody approved “${action ?? ''}” in time in case ${number}`,
    })[what],
  changes: (total) => `${total} changes in cases`,
  summary: 'The last 24 hours',
  week: (days) => `The week of ${days}`,
  weekAlerts: (total, before) =>
    `${total === 0 ? 'No alerts' : total === 1 ? '1 alert' : `${total} alerts`} (${before} the week before)`,
  openSevere: (count) =>
    count === 1
      ? '1 of level high or critical is still open'
      : `${count} of level high or critical are still open`,
  real: (count) =>
    count === 1 ? '1 was part of a real incident' : `${count} were part of a real incident`,
  casesOf: (opened, closed) => `Cases: ${opened} opened, ${closed} closed`,
  quiet: 'No new alerts',
  unseen: (count) =>
    count === 1 ? '1 alert that nobody has looked at' : `${count} alerts that nobody has looked at`,
  openCases: (open, without) =>
    `${open === 1 ? '1 open case' : `${open} open cases`}${without === 0 ? '' : `, ${without} without an owner`}`,
  silent: (count) =>
    count === 1 ? '1 host stopped sending events' : `${count} hosts stopped sending events`,
  lookFirst: 'Look first at',
  points: (points) => `${points} points`,
  something: 'There is something new in Ámbar',
  test: { title: 'Ámbar can write here', line: 'This is a test from its Notifications page.' },
  open: {
    alert: 'See the alert',
    alerts: 'See the alerts',
    case: 'See the case',
    cases: 'See the cases',
    report: 'See the report',
    dashboard: 'Open Ámbar',
  },
};

const ES: Words = {
  locale: 'es-419',
  level: {
    informational: 'Informativa',
    low: 'Baja',
    medium: 'Media',
    high: 'Alta',
    critical: 'Crítica',
  },
  levels: {
    informational: 'informativas',
    low: 'bajas',
    medium: 'medias',
    high: 'altas',
    critical: 'críticas',
  },
  resolution: {
    true_positive: 'verdadero positivo',
    false_positive: 'falso positivo',
    benign: 'benigno',
    mistake: 'abierto por error',
  },
  alertOn: (level, host) =>
    `Alerta ${ES.level[level].toLowerCase()}${host === null ? '' : ` en ${host}`}`,
  newAlerts: (total) => `${total} alertas nuevas`,
  ofThem: (count, level) =>
    count === 1
      ? `1 de ellas ${ES.level[level].toLowerCase()}`
      : `${count} de ellas ${ES.levels[level]}`,
  more: (count) => `y ${count} más`,
  changed: ({ number, what, by, to, resolution, action }) =>
    ({
      opened: `${by} abrió el caso ${number}`,
      owner:
        to === null
          ? `${by} dejó el caso ${number} sin nadie a cargo`
          : to === by
            ? `${by} quedó a cargo del caso ${number}`
            : `${by} dejó a ${to} a cargo del caso ${number}`,
      closed: `${by} cerró el caso ${number}${resolution === null ? '' : `: ${ES.resolution[resolution]}`}`,
      reopened: `${by} abrió de nuevo el caso ${number}`,
      asked: `${by} pide aprobar «${action ?? ''}» en el caso ${number}`,
      failed: `No se hizo «${action ?? ''}» en el caso ${number}`,
      expired: `Nadie aprobó a tiempo «${action ?? ''}» en el caso ${number}`,
    })[what],
  changes: (total) => `${total} cambios en los casos`,
  summary: 'Las últimas 24 horas',
  week: (days) => `La semana del ${days}`,
  weekAlerts: (total, before) =>
    `${total === 0 ? 'Ninguna alerta' : total === 1 ? '1 alerta' : `${total} alertas`} (${before} la semana anterior)`,
  openSevere: (count) =>
    count === 1
      ? '1 de nivel alto o crítico sigue sin cerrar'
      : `${count} de nivel alto o crítico siguen sin cerrar`,
  real: (count) =>
    count === 1 ? '1 era de un incidente real' : `${count} eran de un incidente real`,
  casesOf: (opened, closed) =>
    `Casos: ${opened} ${opened === 1 ? 'abierto' : 'abiertos'}, ${closed} ${closed === 1 ? 'cerrado' : 'cerrados'}`,
  quiet: 'Ninguna alerta nueva',
  unseen: (count) =>
    count === 1 ? '1 alerta que nadie ha revisado' : `${count} alertas que nadie ha revisado`,
  openCases: (open, without) =>
    `${open === 1 ? '1 caso abierto' : `${open} casos abiertos`}${without === 0 ? '' : `, ${without} sin nadie a cargo`}`,
  silent: (count) =>
    count === 1 ? '1 host dejó de enviar eventos' : `${count} hosts dejaron de enviar eventos`,
  lookFirst: 'Revisa primero',
  points: (points) => `${points} puntos`,
  something: 'Hay algo nuevo en Ámbar',
  test: {
    title: 'Ámbar puede escribir aquí',
    line: 'Es una prueba desde su página Notificaciones.',
  },
  open: {
    alert: 'Ver la alerta',
    alerts: 'Ver las alertas',
    case: 'Ver el caso',
    cases: 'Ver los casos',
    report: 'Ver el informe',
    dashboard: 'Abrir Ámbar',
  },
};

const WORDS: Record<MessageLanguage, Words> = { en: EN, es: ES };

/** The highest level that there is, and how many have it. */
function highest(levels: LevelCounts): [Level, number] | undefined {
  const level = LEVELS.findLast((name) => (levels[name] ?? 0) > 0);
  return level === undefined ? undefined : [level, levels[level] ?? 0];
}

const listOf = (words: Words, values: readonly string[]) =>
  new Intl.ListFormat(words.locale, { type: 'conjunction' }).format(values);

/** "1 critical, 3 high, and 20 medium": those that there are, the highest first. */
function byLevel(levels: LevelCounts, words: Words): string {
  const counted = LEVELS.toReversed().flatMap((level) => {
    const count = levels[level] ?? 0;
    if (count === 0) return [];
    return `${count} ${count === 1 ? words.level[level].toLowerCase() : words.levels[level]}`;
  });
  return listOf(words, counted);
}

/** What waits for somebody now. */
const waiting = (
  { unseen, openCases, casesWithoutOwner, silentHosts }: Counted | Week,
  words: Words,
): string[] => [
  ...(unseen > 0 ? [words.unseen(unseen)] : []),
  ...(openCases > 0 ? [words.openCases(openCases, casesWithoutOwner)] : []),
  ...(silentHosts > 0 ? [words.silent(silentHosts)] : []),
];

function weekLines(content: Week, words: Words): string[] {
  const { total, before, levels, openSevere, real, casesOpened, casesClosed } = content;
  const alerts = words.weekAlerts(total, before);
  return [
    total === 0 ? alerts : `${alerts}: ${byLevel(levels, words)}`,
    ...(openSevere > 0 ? [words.openSevere(openSevere)] : []),
    ...(real > 0 ? [words.real(real)] : []),
    ...(casesOpened + casesClosed > 0 ? [words.casesOf(casesOpened, casesClosed)] : []),
    ...waiting(content, words),
  ];
}

function summaryLines(content: Counted, words: Words): string[] {
  const { total, levels, hosts } = content;
  return [
    total === 0 ? words.quiet : `${words.newAlerts(total)}: ${byLevel(levels, words)}`,
    ...waiting(content, words),
    ...(hosts.length > 0
      ? [
          `${words.lookFirst}: ${listOf(
            words,
            hosts.map(({ name, points }) => `${named(name)} (${words.points(points)})`),
          )}`,
        ]
      : []),
  ];
}

/**
 * What a message says to whoever reads it, with a mark on each side of the names that others wrote
 * (`splitNames`), for a program that makes links and mentions of what it finds in a text.
 */
export function markedText(
  content: Content,
  { language, timeZone, dashboardUrl }: Reader,
  written: Date,
): Text {
  const words = WORDS[language];
  const near: Intl.DateTimeFormatOptions = {
    timeZone,
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  };
  const time = new Intl.DateTimeFormat(words.locale, near);
  const timeAndYear = new Intl.DateTimeFormat(words.locale, { ...near, year: 'numeric' });
  const link = (label: string, path: string) =>
    dashboardUrl === null ? null : { label, url: `${dashboardUrl}${path}` };

  switch (content.kind) {
    case 'alerts': {
      const { total, alerts, levels } = content;
      const titleOf = (alert: (typeof alerts)[number]) =>
        monitorMeta(alert.ruleId)?.title[language] ?? named(titleIn(language, alert));
      const hostOf = ({ host }: (typeof alerts)[number]) =>
        host === null ? null : named(host) || null;
      // The alerts of a log that somebody uploads can be of years ago, and are told now.
      const when = (alert: (typeof alerts)[number]) => {
        const at = new Date(alert.at);
        const far = Math.abs(written.getTime() - at.getTime()) >= NEEDS_ITS_YEAR_MS;
        return (far ? timeAndYear : time).format(at);
      };
      const [first] = alerts;
      if (total === 1 && first !== undefined) {
        return {
          title: words.alertOn(first.level, hostOf(first)),
          lines: [titleOf(first), when(first)],
          link: link(words.open.alert, `/alerts/${first.id}`),
        };
      }
      const top = highest(levels);
      const some = top !== undefined && top[1] < total ? `, ${words.ofThem(top[1], top[0])}` : '';
      return {
        title: `${words.newAlerts(total)}${some}`,
        lines: [
          ...alerts.map((alert) => {
            const host = hostOf(alert);
            return `${words.level[alert.level]}: ${titleOf(alert)}${host === null ? '' : ` (${host})`}, ${when(alert)}`;
          }),
          ...(total > alerts.length ? [words.more(total - alerts.length)] : []),
        ],
        link: link(words.open.alerts, '/alerts?status=new'),
      };
    }
    case 'cases': {
      const { total } = content;
      const changes = content.changes.map((change): Change => ({
        ...change,
        title: named(change.title),
        by: named(change.by),
        to: change.to === null ? null : named(change.to),
        action: change.action === null ? null : named(change.action),
      }));
      const [first] = changes;
      if (total === 1 && first !== undefined) {
        return {
          title: words.changed(first),
          lines: [first.title],
          link: link(words.open.case, `/cases/${first.id}`),
        };
      }
      return {
        title: words.changes(total),
        lines: [
          ...changes.map((change) => `${words.changed(change)} (${change.title})`),
          ...(total > MAX_NAMED ? [words.more(total - MAX_NAMED)] : []),
        ],
        link: link(words.open.cases, '/cases?state=all'),
      };
    }
    case 'summary':
      return {
        title: words.summary,
        lines: summaryLines(content, words),
        link: link(words.open.dashboard, '/'),
      };
    case 'week': {
      const days = new Intl.DateTimeFormat(words.locale, {
        timeZone: 'UTC',
        day: 'numeric',
        month: 'long',
      });
      const at = (day: string) => Date.parse(`${day}T00:00:00Z`);
      const range = days.formatRange(at(content.week), at(addDays(content.week, 6)));
      return {
        // It comes with thin spaces, which some programs draw as a box.
        title: words.week(range.replace(/\s/gu, ' ')),
        lines: weekLines(content, words),
        link: link(words.open.report, `/reports?week=${content.week}`),
      };
    }
    case 'test':
      return {
        title: words.test.title,
        lines: [words.test.line],
        link: link(words.open.dashboard, '/'),
      };
  }
}

/** A text without its marks, and where each name is in it. */
export function splitNames(marked: string): {
  text: string;
  names: { offset: number; length: number }[];
} {
  const names: { offset: number; length: number }[] = [];
  let text = '';
  for (const piece of marked.split(OPEN)) {
    const [name = '', rest] = piece.split(CLOSE);
    if (rest !== undefined) names.push({ offset: text.length, length: name.length });
    text += name + (rest ?? '');
  }
  return { text, names };
}

/** What a message says to whoever reads it. */
export function textOf(content: Content, reader: Reader, written: Date): Text {
  const { title, lines, link } = markedText(content, reader, written);
  const without = (marked: string) => splitNames(marked).text;
  return { title: without(title), lines: lines.map(without), link };
}

/**
 * What is said when a destination does not take a message as it is: that there is something, in
 * words that nobody else wrote.
 */
export function shortText({ language, dashboardUrl }: Reader): Text {
  const words = WORDS[language];
  return {
    title: words.something,
    lines: [],
    link: dashboardUrl === null ? null : { label: words.open.dashboard, url: `${dashboardUrl}/` },
  };
}
