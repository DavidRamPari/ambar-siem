/** The text that Prometheus reads (S46, ARCHITECTURE §7.7). */
import { describe, expect, it } from 'vitest';
import { metricsText } from '../../src/health/metrics.js';

describe('metricsText', () => {
  it('says what each one is before its values, and leaves out what nobody knows', () => {
    expect(
      metricsText([
        { name: 'a_total', help: 'Some of them.', type: 'counter', value: 3 },
        { name: 'b_bytes', help: 'Unknown.', type: 'gauge', value: null },
        {
          name: 'c',
          help: 'By how they are.',
          type: 'gauge',
          value: {
            label: 'status',
            values: [
              ['ok', 2],
              ['odd "\\\n', 0.5],
            ],
          },
        },
        { name: 'd', help: 'None.', type: 'gauge', value: { label: 'x', values: [] } },
      ]),
    ).toBe(
      [
        '# HELP a_total Some of them.',
        '# TYPE a_total counter',
        'a_total 3',
        '# HELP c By how they are.',
        '# TYPE c gauge',
        'c{status="ok"} 2',
        'c{status="odd \\"\\\\\\n"} 0.5',
        '',
      ].join('\n'),
    );
  });
});
