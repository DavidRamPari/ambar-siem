/** What somebody writes of a list of threat indicators (S27), and until when one is good. */
import { MAX_LIST_DAYS, type IndicatorList } from '@centinela/shared';

export interface ListDraft {
  name: string;
  origin: string;
  terms: string;
  days: string;
}

export const EMPTY_DRAFT: ListDraft = { name: '', origin: '', terms: '', days: '' };

export const draftOf = ({ name, origin, terms, days }: IndicatorList): ListDraft => ({
  name,
  origin: origin ?? '',
  terms: terms ?? '',
  days: days === null ? '' : String(days),
});

/** Null when the days are not a number that can be used. */
export function bodyOf({ name, origin, terms, days }: ListDraft) {
  const whole = days.trim() === '' ? null : Number(days);
  if (name.trim() === '') return null;
  if (whole !== null && !(Number.isInteger(whole) && whole >= 1 && whole <= MAX_LIST_DAYS)) {
    return null;
  }
  return { name: name.trim(), origin: origin.trim(), terms: terms.trim(), days: whole };
}

/** Whether the time for which a list is good is over. */
export const isPast = ({ goodUntil }: Pick<IndicatorList, 'goodUntil'>, now = Date.now()) =>
  goodUntil !== null && Date.parse(goodUntil) <= now;
