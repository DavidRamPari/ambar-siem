import type { Bucket } from '@centinela/shared';
import { clsx } from 'clsx';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Tooltip, XAxis, YAxis } from 'recharts';
import { needsItsYear, useFormat } from '../../lib/format';
import { chartYWidth, countTicks, maxCount } from './axis';

interface TimeSeriesChartProps {
  label: string;
  data: ReadonlyArray<{ t: string; count: number }>;
  bucket: Bucket;
  kind: 'area' | 'bar';
  /** Series colour: events are neutral grey, alerts amber (DESIGN.md §5). */
  series: 'events' | 'alerts';
  /** Height class of the plot; the panels of direction D use short charts. */
  heightClass?: string;
  /**
   * Room for the y axis, when another chart above or below shares the time axis: both take
   * the wider of the two, so an hour is at the same place in each.
   */
  yWidth?: number;
  /** Leave the hours to the chart below. */
  hideTimes?: boolean;
  /** What a value is, when it is not how many there are of something. */
  say?: (value: number) => string;
}

const axis = {
  stroke: 'var(--c-line)',
  tick: { fill: 'var(--c-muted)', fontSize: 12 },
  tickLine: false,
} as const;
const tooltipStyle = {
  background: 'var(--c-raised)',
  border: '1px solid var(--c-line-strong)',
  color: 'var(--c-fg)',
  borderRadius: 6,
  fontSize: 13,
};

/**
 * Counts over time. The chart is decorative for screen readers; the same numbers are in a
 * visually hidden table (ARCHITECTURE §11: charts have text alternatives).
 */
export function TimeSeriesChart({
  label,
  data,
  bucket,
  kind,
  series,
  heightClass = 'h-44',
  yWidth,
  hideTimes = false,
  say,
}: TimeSeriesChartProps) {
  const format = useFormat();
  const text = say ?? ((value: number) => format.number(value));
  // A day is told by its noon: when the clocks change, some days begin an hour before midnight.
  const noon = (iso: string) => new Date(Date.parse(iso) + 12 * 60 * 60 * 1000).toISOString();
  const [first] = data;
  const years = first !== undefined && needsItsYear(first.t);
  const day = (iso: string) =>
    years ? format.date(iso) : (format.shortDateTime(iso).split(',')[0] ?? iso);
  const tick = (iso: string) => (bucket === '1d' ? day(noon(iso)) : format.time(iso));
  const whole = (iso: string) => (bucket === '1d' ? format.date(noon(iso)) : format.dateTime(iso));
  const points = data.map((point) => ({ ...point }));
  const ticks = countTicks(maxCount(data));
  const color = series === 'events' ? 'var(--c-chart-events)' : 'var(--c-chart-alerts)';
  const common = {
    data: points,
    responsive: true,
    // The chart is hidden from assistive technology (the table below carries the numbers),
    // so it must not take keyboard focus either.
    accessibilityLayer: false,
    style: { width: '100%', height: '100%' },
    margin: { top: 8, right: 4, bottom: 0, left: 0 },
  };
  const children = [
    <CartesianGrid key="grid" stroke="var(--c-line)" vertical={false} />,
    <XAxis
      key="x"
      dataKey="t"
      tickFormatter={hideTimes ? () => '' : tick}
      height={hideTimes ? 6 : 30}
      minTickGap={28}
      {...axis}
    />,
    <YAxis
      key="y"
      allowDecimals={false}
      ticks={ticks}
      domain={[0, ticks.at(-1) ?? 1]}
      interval={0}
      width={yWidth ?? chartYWidth(data, text)}
      tickFormatter={text}
      axisLine={false}
      {...axis}
    />,
    <Tooltip
      key="tooltip"
      contentStyle={tooltipStyle}
      labelStyle={{ color: 'var(--c-muted)' }}
      itemStyle={{ color: 'var(--c-fg)' }}
      cursor={kind === 'bar' ? { fill: 'var(--c-hover)' } : { stroke: 'var(--c-line-strong)' }}
      labelFormatter={(value) => (typeof value === 'string' ? whole(value) : '')}
      formatter={(value) => [typeof value === 'number' ? text(value) : '', label]}
    />,
  ];
  return (
    <figure className="m-0 flex flex-1 flex-col">
      {/* The drawing takes the box's size and never gives it one, so a box may grow (flex-1). */}
      <div className={clsx('relative *:absolute! *:inset-0', heightClass)} aria-hidden="true">
        {kind === 'area' ? (
          <AreaChart {...common}>
            {children}
            <Area
              type="monotone"
              dataKey="count"
              stroke={color}
              strokeWidth={2}
              fill="var(--c-chart-events-fill)"
              fillOpacity={1}
              isAnimationActive={false}
            />
          </AreaChart>
        ) : (
          <BarChart {...common}>
            {children}
            <Bar dataKey="count" fill={color} radius={[2, 2, 0, 0]} isAnimationActive={false} />
          </BarChart>
        )}
      </div>
      {/* The box is hidden, not the table: a table ignores the one-pixel height of `sr-only`,
          and its 24 rows left a blank screen under the page (S50b-03). */}
      <div className="sr-only">
        <table>
          <caption>{label}</caption>
          <tbody>
            {data.map((point) => (
              <tr key={point.t}>
                <th scope="row">{whole(point.t)}</th>
                <td>{text(point.count)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </figure>
  );
}
