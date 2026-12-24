import { describe, expect, it } from 'vitest';
import { EventView } from '../../src/detection/event-view.js';
import { buildRulePlan, selectRules } from '../../src/detection/prefilter.js';
import { compileDetection, createCompileCache } from '../../src/detection/sigma/compile.js';
import type { LiteralField } from '../../src/detection/sigma/literal-index.js';
import { ruleSetFrom, sigmaRule } from './helpers.js';

/** The fields where the prefilter looks for what a detection needs, and in how many texts. */
function asked(detection: Record<string, unknown>): { fields: string[]; texts: number } | null {
  const cache = createCompileCache();
  const { requires } = compileDetection(detection, cache);
  if (requires === null) return null;
  const owners = [...requires].map((id) => cache.literals.fieldOf(id) as LiteralField);
  return {
    fields: [...new Set(owners.map(({ field }) => field ?? 'message'))],
    texts: requires.size,
  };
}

describe('what a rule asks for', () => {
  it('is the text that is least often there, and not the shortest list', () => {
    const selection = {
      'cs-method': 'GET',
      'sc-status': 200,
      'cs-uri-stem|contains': ['/cgi-bin/luci', '/boaform/admin', '/goform/setmac'],
    };
    expect(asked({ selection, condition: 'selection' })).toEqual({
      fields: ['cs-uri-stem'],
      texts: 3,
    });
  });

  it('is one value of |all, the one that says most', () => {
    const cache = createCompileCache();
    const { requires } = compileDetection(
      { s: { 'CommandLine|contains|all': [' /c ', 'vssadmin', 'del'] }, condition: 's' },
      cache,
    );
    const [id] = requires ?? [];
    const slot = cache.literals.fieldOf(id ?? -1)?.slot ?? -1;
    expect(requires?.size).toBe(1);
    expect(cache.literals.match(slot, 'x vssadmin x').has(id ?? -1)).toBe(true);
  });

  it('comes from the fixed part of a wildcard and of a regular expression', () => {
    const one = (key: string, value: unknown) => asked({ s: { [key]: value }, condition: 's' });
    expect(one('Image', '*\\Temp\\*.scr')).toEqual({ fields: ['Image'], texts: 1 });
    expect(one('Image|re', '\\\\Temp\\\\[a-z]{8}\\.(tmp|dll)$')).toEqual({
      fields: ['Image'],
      texts: 1,
    });
    expect(one('Image|re|i', '(foo|bar)[0-9]')).toEqual({ fields: ['Image'], texts: 2 });
    expect(one('Image|re', '[a-z]{8}')).toBeNull();
    expect(one('Image', null)).toBeNull();
    expect(one('Image|exists', true)).toBeNull();
    // One value of which nothing is known is enough.
    expect(one('Image|re', ['Temp', '[a-z]{8}'])).toBeNull();
  });

  it('is nothing for what must not be there', () => {
    expect(asked({ s: { a: 'long enough' }, condition: 'not s' })).toBeNull();
  });
});

describe('selectRules', () => {
  const ruleSet = ruleSetFrom({
    'centinela/a.yml': sigmaRule({ title: 'A', detection: { s: { f: 'x' }, condition: 'not s' } }),
    'centinela/b.yml': sigmaRule({
      title: 'B',
      detection: { s: { 'f|contains': ['needle', 'needles'] }, condition: 's' },
    }),
    'centinela/c.yml': sigmaRule({
      title: 'C',
      detection: { s: { 'g|contains': 'other' }, condition: 's' },
    }),
  });
  const { sigma, literals } = ruleSet;
  const titles = (plan: ReturnType<typeof buildRulePlan>, fields: Record<string, string>) =>
    selectRules(plan, new EventView({ message: '', fields }), literals).map(
      ({ meta }) => meta.title,
    );

  it('gives each rule once, in the order of the plan', () => {
    const plan = buildRulePlan(sigma, literals);
    expect(titles(plan, { f: 'needles', g: 'other' })).toEqual(['A', 'B', 'C']);
    expect(titles(plan, { f: 'nothing' })).toEqual(['A']);
    expect(titles(plan, { f: 'a needle' })).toEqual(['A', 'B']);
  });

  it('goes on after four thousand million events', () => {
    const plan = buildRulePlan(sigma, literals);
    // The first event takes B, and nothing else does until the count begins again.
    expect(titles(plan, { f: 'needles' })).toEqual(['A', 'B']);
    plan.turn = 0xfffffffe;
    expect(titles(plan, { f: 'nothing' })).toEqual(['A']);
    expect(titles(plan, { f: 'needles' })).toEqual(['A', 'B']);
    expect(plan.turn).toBe(1);
  });
});
