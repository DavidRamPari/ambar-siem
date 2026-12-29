import { describe, expect, it } from 'vitest';
import {
  exceptionBodySchema,
  exceptionPatchBodySchema,
  exceptionsQuerySchema,
  exceptionValueProblem,
  noiseQuerySchema,
  type ExceptionKind,
} from '../src/index.js';

const RULE = '0022869c-49f7-4ff2-ba03-85ac42ddac58';

const body = {
  ruleId: RULE,
  conditions: [{ field: 'user.name', kind: 'is', values: ['backup'] }],
  reason: 'The nightly backup',
  days: 90,
};
const paths = (value: unknown) =>
  exceptionBodySchema.safeParse(value).error?.issues.map((issue) => issue.path.join('.')) ?? [];

describe('a value of an exception', () => {
  it.each<[ExceptionKind, string, string | undefined]>([
    ['is', '*', undefined],
    ['is', 'a', undefined],
    ['starts', 'C:\\', undefined],
    ['starts', '/b', 'must have at least 3 characters'],
    ['contains', '   ', 'must have at least 3 characters'],
    ['network', '10.0.0.7', undefined],
    ['network', '2001:db8::7', undefined],
    ['network', '10.0.0.0/24', undefined],
    ['network', '10.0.0.0/8', undefined],
    ['network', '10.0.0.0/7', 'must be /8 or longer'],
    ['network', '2001:db8::/16', undefined],
    ['network', '2001::/15', 'must be /16 or longer'],
    ['network', '10.0.0.0/33', 'must be an address or a network, such as 10.0.0.0/24'],
    ['network', 'web-01', 'must be an address or a network, such as 10.0.0.0/24'],
  ])('%s %j: %s', (kind, value, problem) => {
    expect(exceptionValueProblem(kind, value)).toBe(problem);
  });
});

describe('what an exception is made with', () => {
  it('has its scope, its conditions, its reason and its end', () => {
    expect(exceptionBodySchema.parse(body)).toEqual({
      ...body,
      closeOpen: false,
      closeAs: 'false_positive',
    });
    const padded = {
      ...body,
      conditions: [{ field: ' user.name ', kind: 'is', values: [' a '] }],
      reason: ' why ',
    };
    // A value is compared as it is, so its spaces stay.
    expect(exceptionBodySchema.parse(padded)).toMatchObject({
      conditions: [{ field: 'user.name', values: [' a '] }],
      reason: 'why',
    });
  });

  it.each<[string, Record<string, unknown>, string]>([
    ['no scope', { ruleId: undefined }, 'ruleId'],
    ['no conditions', { conditions: [] }, 'conditions'],
    [
      'more than ten conditions',
      { conditions: Array.from({ length: 11 }, () => body.conditions[0]) },
      'conditions',
    ],
    [
      'another way to compare',
      { conditions: [{ ...body.conditions[0], kind: 're' }] },
      'conditions.0.kind',
    ],
    [
      'more than fifty values',
      { conditions: [{ ...body.conditions[0], values: Array.from({ length: 51 }, String) }] },
      'conditions.0.values',
    ],
    [
      'a character that cannot be stored',
      { conditions: [{ ...body.conditions[0], values: ['a\u0000'] }] },
      'conditions.0.values.0',
    ],
    ['a reason with nothing in it', { reason: ' ' }, 'reason'],
    ['no end', { days: undefined }, 'days'],
    ['more than a year', { days: 366 }, 'days'],
    ['more than ninety days for every rule', { ruleId: null, days: 91 }, 'days'],
    ['closing them as an attack', { closeOpen: true, closeAs: 'true_positive' }, 'closeAs'],
    ['something else', { until: '2027-01-01' }, ''],
  ])('and not %s', (_name, change, path) => {
    expect(paths({ ...body, ...change })).toEqual([path]);
  });

  it('is changed in its reason or its end, one of them at least', () => {
    expect(exceptionPatchBodySchema.parse({ days: 30 })).toEqual({ days: 30 });
    for (const wrong of [{}, { days: 0 }, { reason: '' }, { conditions: body.conditions }]) {
      expect(exceptionPatchBodySchema.safeParse(wrong).success, JSON.stringify(wrong)).toBe(false);
    }
  });
});

describe('what is asked about them', () => {
  it('is those in force, and the noise of thirty days, unless it says so', () => {
    expect(exceptionsQuerySchema.parse({})).toEqual({ state: 'active' });
    expect(exceptionsQuerySchema.safeParse({ state: 'ended' }).success).toBe(false);
    expect(noiseQuerySchema.parse({})).toEqual({ days: 30 });
    expect(noiseQuerySchema.parse({ days: '7' })).toEqual({ days: 7 });
    expect(noiseQuerySchema.safeParse({ days: '8' }).success).toBe(false);
  });
});
