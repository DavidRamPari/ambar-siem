/**
 * Metrics as Prometheus reads them (S46, docs/ARCHITECTURE.md §7.7): the text format, version
 * 0.0.4. The names keep the code's name, like everything else that a program reads (S49-02).
 */

export const METRICS_CONTENT_TYPE = 'text/plain; version=0.0.4; charset=utf-8';

export interface Metric {
  name: string;
  help: string;
  type: 'counter' | 'gauge';
  /** One value, or one for each value of a label. A value that nobody knows is left out. */
  value: number | null | { label: string; values: readonly (readonly [string, number])[] };
}

/** In a label, a backslash, a quote and an end of line have to be written another way. */
const escaped = (text: string): string =>
  text.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('\n', '\\n');

export function metricsText(metrics: readonly Metric[]): string {
  const lines = metrics.flatMap(({ name, help, type, value }) => {
    if (value === null) return [];
    const samples =
      typeof value === 'number'
        ? [`${name} ${value}`]
        : value.values.map(([of, count]) => `${name}{${value.label}="${escaped(of)}"} ${count}`);
    return samples.length === 0
      ? []
      : [`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`, ...samples];
  });
  return `${lines.join('\n')}\n`;
}
