/**
 * The summary of a week (S35, ARCHITECTURE §7.5): what was raised, what people did about it and
 * what is still to be done, for somebody who does not look at the dashboard. The page puts the
 * numbers in words. Everything is read at one moment, so its parts agree with each other.
 */
import {
  MAX_WEEK_CASES,
  MAX_WEEK_EXCEPTIONS,
  MAX_WEEK_HOSTS,
  MAX_WEEK_RULES,
  type PlaybookLanguage,
  type WeekReport,
} from '@centinela/shared';
import { casesDuring } from '../db/cases.js';
import { hostStates } from '../db/hosts.js';
import { withTransaction } from '../db/sql.js';
import {
  alertsOfWeek,
  exceptionsOfWeek,
  rulesOfWeek,
  waitingNow,
  watchedInWeek,
} from '../db/week.js';
import type { AppDeps } from '../deps.js';
import { createExplain } from './explain.js';
import { daysOfWeek } from './week-days.js';

/** Of a week that ended before this, nobody asks what there is to do today. */
const RECENT_MS = 7 * 24 * 60 * 60 * 1000;

export interface AskedWeek {
  week: string;
  timeZone: string;
  lang: PlaybookLanguage;
}

export async function makeWeekReport(
  { pool, rules, config }: Pick<AppDeps, 'pool' | 'rules' | 'config'>,
  { week, timeZone, lang }: AskedWeek,
  now: Date,
): Promise<WeekReport> {
  const { before, days, to } = daysOfWeek(week, timeZone);
  const from = days[0]?.from ?? before;
  const period = { from, to };
  await rules.ready();
  const explain = createExplain({ config, rules }, lang);
  return withTransaction(pool, async (client) => {
    await client.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
    const alerts = await alertsOfWeek(client, before, days, to);
    const found = await rulesOfWeek(client, period, MAX_WEEK_RULES);
    const cases = await casesDuring(client, period, MAX_WEEK_CASES);
    const watched = await watchedInWeek(client, period);
    const exceptions = await exceptionsOfWeek(client, period, now, MAX_WEEK_EXCEPTIONS);
    let pending: WeekReport['pending'] = null;
    if (now.getTime() - to.getTime() < RECENT_MS) {
      const hosts = await hostStates(client, now);
      const silent = hosts.filter(({ status }) => status === 'silent');
      pending = {
        ...(await waitingNow(client)),
        silentHosts: {
          items: silent
            .slice(0, MAX_WEEK_HOSTS)
            .map(({ name, lastSeenAt }) => ({ name, lastSeenAt })),
          total: silent.length,
        },
      };
    }
    return {
      at: now.toISOString(),
      week,
      timeZone,
      from: from.toISOString(),
      to: to.toISOString(),
      alerts,
      cases,
      rules: found.rules.map((rule) => ({ ...rule, ...explain(rule) })),
      moreRules: found.more,
      watched,
      exceptions: {
        ...exceptions,
        items: exceptions.items.map(({ ruleId, ...exception }) => ({
          ...exception,
          // One of a rule that is not there any more is still told, by the id of the rule.
          rule: ruleId === null ? null : (rules.get(ruleId)?.meta.title ?? ruleId),
        })),
      },
      pending,
    };
  });
}
