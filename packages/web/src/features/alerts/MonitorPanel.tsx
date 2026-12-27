/**
 * The monitor behind a system alert (S14): Centinela watching its own inputs, not a rule
 * matching events. Its title and description come from the server in both languages.
 */
import type { Alert, MonitorMeta } from '@centinela/shared';
import { clsx } from 'clsx';
import { Archive, BellRing, HeartPulse, Server } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { None } from '../../components/ui/None';
import { Panel } from '../../components/ui/Panel';
import { isLanguage } from '../../i18n';
import { LicenseValue } from './RulePanel';

const LINK = 'text-link underline decoration-line-strong underline-offset-3 hover:decoration-link';

export function MonitorPanel({ alert, monitor }: { alert: Alert; monitor: MonitorMeta | null }) {
  const { t, i18n } = useTranslation();
  const language = isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
  return (
    <Panel title={t('alertDetail.monitor.title')}>
      {monitor === null ? (
        <p className="mb-3 text-muted">{t('alertDetail.monitor.missing')}</p>
      ) : null}
      <DescriptionList
        items={[
          { term: t('rules.fields.name'), value: monitor?.title[language] ?? alert.ruleTitle },
          { term: t('rules.fields.type'), value: t(`ruleTypes.${alert.ruleType}`) },
          { term: t('rules.fields.author'), value: alert.author ?? <None /> },
          { term: t('rules.fields.license'), value: <LicenseValue license={alert.license} /> },
        ]}
      />
    </Panel>
  );
}

/** Where something can be done about what a monitor saw. */
const NEXT = {
  'centinela-host-silent': ['/hosts', Server, 'hosts'],
  'centinela-lines-unread': ['/hosts', Server, 'lines'],
  'centinela-archive-stuck': ['/events', Archive, 'archive'],
  'centinela-notices-stuck': ['/notifications', BellRing, 'notifications'],
} as const;
const HEALTH = ['/health', HeartPulse, 'health'] as const;
const hasItsPage = (id: string): id is keyof typeof NEXT => id in NEXT;

/**
 * What to do next: look at what it is about, or at the page that says all that is wrong (S46). What
 * is of one host is on the page of the hosts with that host open (S59).
 */
export function MonitorNext({ monitorId, host }: { monitorId: string; host: string | undefined }) {
  const { t } = useTranslation();
  const [to, Icon, about] = hasItsPage(monitorId) ? NEXT[monitorId] : HEALTH;
  const ofHost = to === '/hosts' && host !== undefined;
  return (
    <div className="flex flex-col gap-3">
      <p className="text-fg">{t(`alertDetail.monitor.${about}Hint`)}</p>
      <Link
        to={ofHost ? `/hosts?host=${encodeURIComponent(host)}` : to}
        className={clsx('flex w-fit items-center gap-2', LINK)}
      >
        <Icon aria-hidden="true" strokeWidth={1.75} className="size-4 shrink-0" />
        <span className="min-w-0 [overflow-wrap:anywhere]">
          {ofHost
            ? t('alertDetail.monitor.hostLink', { host })
            : t(`alertDetail.monitor.${about}Link`)}
        </span>
      </Link>
    </div>
  );
}
