/** The capacity measurements as Markdown tables, for docs/CAPACITY.md (S18). */
import type { LoadStep } from './load.js';
import type { SearchResult, StatementPlan, Storage } from './measure.js';

export interface CapacityReport {
  machine: string;
  versions: string;
  /** PostgreSQL's memory settings, as `SHOW` gives them. */
  settings: Readonly<Record<string, string>>;
  /** What was loaded; null when the database was measured as it was. */
  load: { days: number; sites: number; seed: number; steps: LoadStep[] } | null;
  storage: Storage;
  searches: SearchResult[];
}

const MILLION = 1_000_000;

export const formatCount = (value: number): string => Math.round(value).toLocaleString('en-US');

/** `431 MB`, `2.14 GB`: decimal units, as disks are sold. */
export function formatBytes(bytes: number): string {
  if (bytes >= 1e9) return `${(bytes / 1e9).toFixed(2)} GB`;
  if (bytes >= 1e6) return `${Math.round(bytes / 1e6)} MB`;
  return `${Math.round(bytes / 1e3)} kB`;
}

/** `0.8 ms`, `42 ms`, `3.10 s`. */
export function formatMs(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return ms >= 10 ? `${Math.round(ms)} ms` : `${ms.toFixed(1)} ms`;
}

const rate = (events: number, seconds: number): number => (seconds > 0 ? events / seconds : 0);

/** The load in at most `parts` stretches of about the same number of events. */
export function mergeSteps(steps: readonly LoadStep[], parts: number): LoadStep[] {
  const total = steps.reduce((sum, step) => sum + step.events, 0);
  const merged: LoadStep[] = [];
  let loaded = 0;
  for (const step of steps) {
    const part = Math.min(parts - 1, Math.floor((loaded / Math.max(1, total)) * parts));
    const current = (merged[part] ??= { events: 0, alerts: 0, seconds: 0, storeSeconds: 0 });
    current.events += step.events;
    current.alerts += step.alerts;
    current.seconds += step.seconds;
    current.storeSeconds += step.storeSeconds;
    loaded += step.events;
  }
  // A part no step begins in leaves a hole.
  return merged.filter((step) => step !== undefined);
}

function table(headers: string[], align: string[], rows: string[][]): string {
  return [headers, align, ...rows].map((cells) => `| ${cells.join(' | ')} |`).join('\n');
}

function loadTable(steps: readonly LoadStep[]): string {
  let before = 0;
  const rows = mergeSteps(steps, 5).map((step) => {
    const row = [
      `${formatCount(before)} to ${formatCount(before + step.events)}`,
      formatCount(rate(step.events, step.seconds)),
      formatCount(rate(step.events, step.storeSeconds)),
      `${Math.round(100 * rate(step.storeSeconds, step.seconds))}%`,
    ];
    before += step.events;
    return row;
  });
  return table(
    ['Events already stored', 'Events/s, everything', 'Events/s, storing only', 'Time storing'],
    ['---', '---:', '---:', '---:'],
    rows,
  );
}

function storageTable(storage: Storage): string {
  const perMillion = (bytes: number) =>
    formatBytes((bytes / Math.max(1, storage.events)) * MILLION);
  const share = (bytes: number) =>
    `${((100 * bytes) / Math.max(1, storage.totalBytes)).toFixed(1)}%`;
  const row = (name: string, bytes: number) => [
    name,
    formatBytes(bytes),
    perMillion(bytes),
    share(bytes),
  ];
  return table(
    ['Part of `events`', 'Size', 'Per million events', 'Share'],
    ['---', '---:', '---:', '---:'],
    [
      row('Rows', storage.tableBytes),
      row('Long values, compressed outside the rows', storage.toastBytes),
      ...storage.indexes.map((index) => row(`\`${index.name}\``, index.bytes)),
      row('**Total**', storage.totalBytes),
    ],
  );
}

function sourceTable(storage: Storage): string {
  return table(
    ['Source', 'Events', 'Row', '`message`', '`fields`'],
    ['---', '---:', '---:', '---:', '---:'],
    storage.sources.map((source) => [
      `\`${source.source}\``,
      formatCount(source.events),
      `${formatCount(source.rowBytes)} B`,
      `${formatCount(source.messageBytes)} B`,
      `${formatCount(source.fieldsBytes)} B`,
    ]),
  );
}

/** The slowest statement of a search, in words: `Index Scan events_pkey, 2 days, 45 pages`. */
export function describePlan(statements: readonly StatementPlan[]): string {
  const [slowest] = [...statements].sort((a, b) => b.ms - a.ms);
  if (!slowest) return '';
  const scans = slowest.scans.map((scan) => {
    const at = scan.lastIndexOf(' ');
    return `${scan.slice(0, at)} \`${scan.slice(at + 1)}\``;
  });
  const days = slowest.days > 0 ? [`${slowest.days} ${slowest.days === 1 ? 'day' : 'days'}`] : [];
  const discarded =
    slowest.discarded > 0 ? [`${formatCount(slowest.discarded)} rows read and discarded`] : [];
  return [...scans, ...days, ...discarded, `${formatCount(slowest.pages)} pages`].join(', ');
}

function searchTable(searches: readonly SearchResult[]): string {
  return table(
    ['Asked for', 'First run', 'Median', 'Slowest', 'How its slowest statement finds the rows'],
    ['---', '---:', '---:', '---:', '---'],
    searches.map((search) => [
      search.label,
      formatMs(search.firstMs),
      formatMs(search.medianMs),
      formatMs(search.slowestMs),
      describePlan(search.statements),
    ]),
  );
}

export function capacityMarkdown(report: CapacityReport): string {
  const { load, storage } = report;
  const settings = Object.entries(report.settings).map(([name, value]) => `${name} ${value}`);
  const loaded = load
    ? `${load.days} days of ${load.sites} ${load.sites === 1 ? 'site' : 'sites'} (seed ${load.seed})`
    : 'an existing database';
  return [
    `- Machine: ${report.machine}`,
    `- Software: ${report.versions}; ${settings.join(', ')}`,
    `- Data: ${loaded}, ${formatCount(storage.events)} events and ${formatCount(storage.alerts)} alerts`,
    ...(load ? ['', '### Ingest', '', loadTable(load.steps)] : []),
    '',
    '### Storage',
    '',
    storageTable(storage),
    '',
    sourceTable(storage),
    '',
    '### Searches',
    '',
    searchTable(report.searches),
    '',
  ].join('\n');
}
