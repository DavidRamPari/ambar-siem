/**
 * A message in words (S34), in English or in Spanish: a title, some lines and a link. Each kind
 * of destination draws them its own way, always as plain text, because the names of hosts and
 * the titles of cases are written by others.
 */
import { LEVELS, type Level, type MessageLanguage, type Resolution } from '@centinela/shared';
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

type Counted = Extract<Content, { kind: 'summary' }>;
type Change = Extract<Content, { kind: 'cases' }>['changes'][number];

interface Words {
  locale: string;
  level: Record<Level, string>;
  /** For several alerts: «3 críticas». */
  levels: Record<Level, string>;
  resolution: Record<Resolution, string>;
  alertOn: (level: Level, host: string | null) => string;
  newAlerts: (total: number) => string;
  /** The highest of them, when it is not all of them. */
  ofThem: (count: number, level: Level) => string;
  more: (count: number) => string;
  changed: (change: Change) => string;
  changes: (total: number) => string;
  summary: string;
  quiet: string;
  unseen: (count: number) => string;
  openCases: (open: number, withoutOwner: number) => string;
  silent: (count: number) => string;
  lookFirst: string;
  points: (points: number) => string;
  something: string;
  test: { title: string; line: string };
  open: { alert: string; alerts: string; case: string; cases: string; dashboard: string };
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
  },
  alertOn: (level, host) => `${EN.level[level]} alert${host === null ? '' : ` on ${host}`}`,
  newAlerts: (total) => `${total} new alerts`,
  ofThem: (count, level) => `${count} of them ${EN.levels[level]}`,
  more: (count) => `and ${count} more`,
  changed: ({ number, what, by, to, resolution }) =>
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
    })[what],
  changes: (total) => `${total} changes in cases`,
  summary: 'The last 24 hours',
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
  },
  alertOn: (level, host) =>
    `Alerta ${ES.level[level].toLowerCase()}${host === null ? '' : ` en ${host}`}`,
  newAlerts: (total) => `${total} alertas nuevas`,
  ofThem: (count, level) =>
    count === 1
      ? `1 de ellas ${ES.level[level].toLowerCase()}`
      : `${count} de ellas ${ES.levels[level]}`,
  more: (count) => `y ${count} más`,
  changed: ({ number, what, by, to, resolution }) =>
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
    })[what],
  changes: (total) => `${total} cambios en los casos`,
  summary: 'Las últimas 24 horas',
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

function summaryLines(content: Counted, words: Words): string[] {
  const { total, levels, unseen, openCases, casesWithoutOwner, silentHosts, hosts } = content;
  const byLevel = LEVELS.toReversed().flatMap((level) => {
    const count = levels[level] ?? 0;
    if (count === 0) return [];
    return `${count} ${count === 1 ? words.level[level].toLowerCase() : words.levels[level]}`;
  });
  return [
    total === 0 ? words.quiet : `${words.newAlerts(total)}: ${listOf(words, byLevel)}`,
    ...(unseen > 0 ? [words.unseen(unseen)] : []),
    ...(openCases > 0 ? [words.openCases(openCases, casesWithoutOwner)] : []),
    ...(silentHosts > 0 ? [words.silent(silentHosts)] : []),
    ...(hosts.length > 0
      ? [
          `${words.lookFirst}: ${listOf(
            words,
            hosts.map(({ name, points }) => `${name} (${words.points(points)})`),
          )}`,
        ]
      : []),
  ];
}

/** What a message says to whoever reads it. */
export function textOf(content: Content, { language, timeZone, dashboardUrl }: Reader): Text {
  const words = WORDS[language];
  const time = new Intl.DateTimeFormat(words.locale, {
    timeZone,
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  });
  const link = (label: string, path: string) =>
    dashboardUrl === null ? null : { label, url: `${dashboardUrl}${path}` };

  switch (content.kind) {
    case 'alerts': {
      const { total, alerts, levels } = content;
      const titleOf = (alert: (typeof alerts)[number]) =>
        monitorMeta(alert.ruleId)?.title[language] ?? alert.title;
      const when = (alert: (typeof alerts)[number]) => time.format(new Date(alert.at));
      const [first] = alerts;
      if (total === 1 && first !== undefined) {
        return {
          title: words.alertOn(first.level, first.host),
          lines: [titleOf(first), when(first)],
          link: link(words.open.alert, `/alerts/${first.id}`),
        };
      }
      const top = highest(levels);
      const some = top !== undefined && top[1] < total ? `, ${words.ofThem(top[1], top[0])}` : '';
      return {
        title: `${words.newAlerts(total)}${some}`,
        lines: [
          ...alerts.map(
            (alert) =>
              `${words.level[alert.level]}: ${titleOf(alert)}${alert.host === null ? '' : ` (${alert.host})`}, ${when(alert)}`,
          ),
          ...(total > alerts.length ? [words.more(total - alerts.length)] : []),
        ],
        link: link(words.open.alerts, '/alerts?status=new'),
      };
    }
    case 'cases': {
      const { total, changes } = content;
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
    case 'test':
      return {
        title: words.test.title,
        lines: [words.test.line],
        link: link(words.open.dashboard, '/'),
      };
  }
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
