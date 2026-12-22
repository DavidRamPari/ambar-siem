/**
 * The y axis of the small charts: three round marks (0, half and top) and the width their
 * labels need. Recharts picks marks of its own and drops the ones that do not fit, which on
 * a chart 90 px tall left "16" and "4" with nothing between them (S50b-03).
 */

/** Steps that read as round numbers, times a power of ten. */
const ROUND_STEPS = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10] as const;

/** `[0, half, top]` for counts up to `max`, with `top` at or just above it; `[0, 1]` for 0 and 1. */
export function countTicks(max: number): number[] {
  if (max <= 1) return [0, 1];
  const half = max / 2;
  const power = 10 ** Math.floor(Math.log10(half));
  // Counts are whole: below ten, a step of 1.5 or 2.5 is not a mark.
  const step = ROUND_STEPS.map((round) => round * power).find(
    (candidate) => candidate >= half && Number.isInteger(candidate),
  );
  const mark = step ?? Math.ceil(half);
  return [0, mark, mark * 2];
}

/**
 * Width of a chart's y axis from its longest label (12 px tabular digits are about 7.2 px
 * wide), so four- and five-digit counts never clip (S4 found "1,500" cut to ",500").
 */
export function yAxisWidth(labels: readonly string[]): number {
  const longest = Math.max(1, ...labels.map((label) => label.length));
  return Math.ceil(longest * 7.2) + 12;
}

export const maxCount = (data: ReadonlyArray<{ count: number }>) =>
  Math.max(0, ...data.map((point) => point.count));

/** The y axis these counts need; two stacked charts take the wider of theirs. */
export function chartYWidth(
  data: ReadonlyArray<{ count: number }>,
  label: (value: number) => string,
): number {
  return yAxisWidth(countTicks(maxCount(data)).map(label));
}
