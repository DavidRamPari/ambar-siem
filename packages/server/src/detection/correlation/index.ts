import type { CompiledCorrelation } from '../types.js';
import { BesideNow } from './beside.js';
import { SilenceState, WindowState } from './closing.js';
import { addsUp } from './settings.js';
import { CorrelationState, type CorrelationWindows } from './state.js';
import { TallyState } from './tally.js';

/** The windows of a correlation, of the kind that what it asks for needs. */
export function windowsOf(rule: CompiledCorrelation): CorrelationWindows {
  if (rule.decidedBy === 'silence') return new SilenceState(rule);
  if (rule.decidedBy === 'window') return new WindowState(rule);
  return new BesideNow(() => (addsUp(rule) ? new TallyState(rule) : new CorrelationState(rule)));
}
