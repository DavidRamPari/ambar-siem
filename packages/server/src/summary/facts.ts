/**
 * What an AI is told of a case (S37, ARCHITECTURE §7.8): what was detected, who it is about and
 * what people did, in plain sentences and with a label in the place of each name. No line of a
 * log is in it. What people wrote is there only when the person who asks chose it.
 */
import type {
  Alert,
  AttackIndex,
  Case,
  CaseAction,
  CaseEntry,
  CaseReport,
  CaseTask,
  PlaybookLanguage,
} from '@centinela/shared';
import { detectionsOf } from '../reports/case-report.js';
import type { Explain } from '../reports/explain.js';
import { cut } from './index.js';
import { createLabels, type LabelKind, type Labels } from './labels.js';
import { WORDS } from './words.js';

/** Rules that are told one by one. */
const MAX_RULES = 20;
/** Names of each kind that go with one rule. */
const MAX_NAMES = 6;
/** The last things that people did. */
const MAX_ENTRIES = 60;
/** Of each text that somebody wrote. */
const MAX_WRITTEN = 600;

const LABEL_OF = { host: 'HOST', user: 'USER', address: 'IP' } as const;

export interface CaseFacts {
  found: Case;
  /** The first to happen goes first. */
  alerts: readonly Alert[];
  entries: readonly CaseEntry[];
  tasks: readonly CaseTask[];
  involved: CaseReport['involved'];
  /** The whole names of everybody with an account: somebody can write them in a comment. */
  people: readonly string[];
  explain: Explain;
  /** Whether a rule came with Ámbar, and with it what it is called and what it says. */
  ours: (ruleId: string) => boolean;
  attack: Pick<AttackIndex, 'techniques'>;
  /** In which language it is told, which is the one of the summary. */
  lang: PlaybookLanguage;
  /** Also what people wrote. */
  written: boolean;
}

export const instructionsFor = (lang: PlaybookLanguage): string =>
  WORDS[lang].instructions.join('\n');

const dayOf = (iso: string) => iso.slice(0, 10);
const hourOf = (iso: string) => iso.slice(11, 16);
/** To the minute, in UTC. */
const when = (iso: string) => `${dayOf(iso)} ${hourOf(iso)}`;

const hostsOf = ({ host, entities }: Alert) => [host ?? [], entities.hosts].flat();

/** Whoever the case names is known before anything is told, so that no text has a name left. */
function labelsFor({ found, alerts, entries, involved, people: everybody }: CaseFacts): Labels {
  const labels = createLabels();
  for (const { kind, name } of involved.items) labels.know(LABEL_OF[kind], name);
  for (const alert of alerts) {
    for (const name of hostsOf(alert)) labels.know('HOST', name);
    for (const name of alert.entities.users) labels.know('USER', name);
    for (const name of alert.entities.ips) labels.know('IP', name);
  }
  const people = [found.openedBy, found.closedBy, found.owner?.username, found.owner?.name];
  people.push(...everybody);
  for (const { by, action } of entries) {
    // What came of an action is written down by Ámbar, and not by a person.
    if (action?.kind === 'ran') continue;
    people.push(by, ...(action?.kind === 'owner' ? [action.from, action.to] : []));
  }
  for (const name of people) if (name) labels.know('PERSON', name);
  return labels;
}

export function tellCase(facts: CaseFacts): { text: string; labels: Labels } {
  const { found, alerts, tasks, involved, explain, ours, attack, lang, written } = facts;
  const words = WORDS[lang];
  const labels = labelsFor(facts);

  /** In one line and between marks that it cannot close. */
  const quoted = (text: string) => {
    const line = labels.hide(text).replace(/[«»]/g, '"').replace(/\s+/g, ' ').trim();
    // Never in the middle of a label: `HOST-1` is another machine than `HOST-12`.
    return `«${cut(line, MAX_WRITTEN)}»`;
  };
  const list = (kind: LabelKind, names: readonly string[]) => {
    const each = new Map(names.map((name) => [name.toLowerCase(), name]));
    const told = [...each.values()].slice(0, MAX_NAMES).map((name) => labels.of(kind, name));
    const more = each.size - told.length;
    return [...told, ...(more > 0 ? [words.more(more)] : [])].join(', ');
  };

  const lines = [words.utc, '', words.caseNumber(found.number), words.opened(when(found.openedAt))];
  lines.push(
    found.closedAt === null || found.resolution === null
      ? words.open
      : words.closed(when(found.closedAt), found.resolution),
  );
  if (written) {
    lines.push(words.title(quoted(found.title)));
    if (found.summary !== null) lines.push(words.ending(quoted(found.summary)));
  }

  const detections = detectionsOf(alerts);
  lines.push('', words.detected);
  if (detections.length === 0) lines.push(words.noAlerts);
  for (const [i, detection] of detections.slice(0, MAX_RULES).entries()) {
    const { ruleId, level, firstSeen, lastSeen } = detection;
    const { title, explained } = explain(detection);
    // What a rule of the organization says is what somebody there wrote.
    const said = (text: string) => (ours(ruleId) ? text : quoted(text));
    const called = said(title);
    const means = explained !== null && (ours(ruleId) || written) ? said(explained.text) : '';
    const those = alerts.filter((alert) => alert.ruleId === ruleId);
    const until = dayOf(firstSeen) === dayOf(lastSeen) ? hourOf(lastSeen) : when(lastSeen);
    const span =
      when(firstSeen) === when(lastSeen)
        ? words.moment(when(firstSeen))
        : words.span(when(firstSeen), until);
    const names = [
      list('HOST', those.flatMap(hostsOf)),
      list(
        'USER',
        those.flatMap(({ entities }) => entities.users),
      ),
      list(
        'IP',
        those.flatMap(({ entities }) => entities.ips),
      ),
    ].filter((some) => some !== '');
    const techniques = detection.techniques.map((id) => {
      const name = attack.techniques.find((technique) => technique.id === id)?.name;
      return name === undefined ? id : `${name} (${id})`;
    });
    lines.push(
      `${i + 1}. [${words.levels[level]}] ${called}`,
      `   ${words.alerts(detection.alerts)}, ${span}; ${words.matches(detection.matches)}`,
      ...(names.length > 0 ? [`   ${words.names(names.join('; '))}`] : []),
      ...(techniques.length > 0 ? [`   ${words.techniques(techniques.join(', '))}`] : []),
      ...(means === '' ? [] : [`   ${words.means(means)}`]),
    );
  }
  if (detections.length > MAX_RULES) lines.push(words.moreRules(detections.length - MAX_RULES));

  if (involved.items.length > 0) lines.push('', words.about);
  for (const { kind, name, alerts: own, importance, address } of involved.items) {
    const threats = involved.threats.filter(({ seen }) => kind === 'address' && seen === name);
    const known = [
      words.inAlerts(own),
      words.importance[importance],
      address === null ? undefined : words.networks[address.network],
      address?.country ? words.country(address.country) : undefined,
      threats.length > 0
        ? words.threats([...new Set(threats.map(({ list }) => quoted(list.name)))].join(', '))
        : undefined,
    ];
    lines.push(
      `${labels.of(LABEL_OF[kind], name)}: ${known.filter((one) => one !== undefined).join(', ')}`,
    );
  }
  for (const kind of ['host', 'user', 'address'] as const) {
    if (involved.more[kind] > 0) lines.push(words.moreOf(kind, involved.more[kind]));
  }

  // Without the names that the case had, nor what an AI wrote, which is not to learn from itself.
  const did = facts.entries.filter(
    ({ action }) => action !== null && action.kind !== 'title' && action.kind !== 'summary',
  );
  lines.push('', words.did);
  if (did.length > MAX_ENTRIES) lines.push(words.earlier(did.length - MAX_ENTRIES));
  for (const { at, by, action } of did.slice(-MAX_ENTRIES)) {
    // Nobody does what an action does: Ámbar writes down what came of it.
    const who = action?.kind === 'ran' ? '' : `${labels.of('PERSON', by)} `;
    const what = action && didOf(action);
    if (what) lines.push(`${when(at)} ${who}${what}`);
  }
  const open = tasks.filter(({ state }) => state === 'open').length;
  if (open > 0) lines.push(words.openTasks(open));
  return { text: lines.join('\n'), labels };

  /** Without what somebody wrote, unless it was asked for. */
  function didOf(action: CaseAction): string | undefined {
    const { actions } = words;
    const also = (text: string | null) => (written && text !== null ? `: ${quoted(text)}` : '');
    const target = 'target' in action ? action.target : undefined;
    const on = target ? labels.of(LABEL_OF[target.kind], target.name) : '';
    switch (action.kind) {
      case 'opened':
        return actions.opened(action.alerts);
      case 'comment':
        return actions.comment(written ? quoted(action.text) : undefined);
      case 'added':
      case 'removed':
        return actions[action.kind](action.alerts.count);
      case 'owner':
        return action.to === null ? actions.left : actions.gave(labels.of('PERSON', action.to));
      case 'closed':
        return actions.closed(action.resolution);
      case 'reopened':
        return actions.reopened;
      case 'tasks':
        return actions.tasks(action.count);
      case 'task': {
        // A step of a guide is what came with Ámbar, and not what somebody wrote.
        const ours = tasks.some(({ text, guide }) => guide !== null && text === action.text);
        const text = written || ours ? ` ${quoted(action.text)}` : '';
        return `${actions.task[action.state]}${text}${also(action.note)}`;
      }
      case 'asked':
        return `${actions.asked(quoted(action.action), on)}${also(action.reason)}`;
      case 'approved':
        return actions.approved(quoted(action.action), on);
      case 'rejected':
        return `${actions.rejected(quoted(action.action), on)}${also(action.note)}`;
      case 'ran':
        return actions.ran[action.state](quoted(action.action), on);
      case 'title':
      case 'summary':
        return undefined;
    }
  }
}
