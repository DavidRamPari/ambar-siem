import type { Alert, License, RuleMeta } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { None } from '../../components/ui/None';
import { Panel } from '../../components/ui/Panel';
import { AGPL_URL, DRL_URL } from '../../lib/links';

/** License with its link; DRL 1.1 requires showing the author and a link to the rule. */
export function LicenseValue({ license }: { license: License | null }) {
  const { t } = useTranslation();
  if (license === 'DRL-1.1')
    return <ExternalLink href={DRL_URL}>{t('rules.license.drl')}</ExternalLink>;
  if (license === 'AGPL-3.0-only')
    return <ExternalLink href={AGPL_URL}>{t('rules.license.agpl')}</ExternalLink>;
  if (license === 'MIT') return <span>{t('rules.license.mit')}</span>;
  return <None feminine />;
}

/**
 * The rule behind an alert, with the attribution DRL 1.1 requires (CLAUDE.md): its author,
 * the link to the rule (at the top right, as in direction D) and the license, with what the
 * author says it looks for.
 */
export function RulePanel({ alert, rule }: { alert: Alert; rule: RuleMeta | null }) {
  const { t } = useTranslation();
  return (
    <Panel
      title={t('alertDetail.rule.title')}
      aside={
        alert.ruleUrl ? (
          <ExternalLink href={alert.ruleUrl}>{t('rules.viewSource')}</ExternalLink>
        ) : (
          <span>{t('rules.noLink')}</span>
        )
      }
    >
      {rule === null ? <p className="mb-3 text-muted">{t('alertDetail.rule.missing')}</p> : null}
      <DescriptionList
        items={[
          {
            term: t('rules.fields.name'),
            value: (
              <Link
                to={`/rules/${alert.ruleId}`}
                className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
              >
                {alert.ruleTitle}
              </Link>
            ),
          },
          ...(rule?.description
            ? [
                {
                  term: t('rules.fields.looksFor'),
                  // The author's own words; rules are written in English.
                  value: <span lang="en">{rule.description}</span>,
                },
              ]
            : []),
          { term: t('rules.fields.author'), value: alert.author ?? <None /> },
          { term: t('rules.fields.license'), value: <LicenseValue license={alert.license} /> },
          ...(rule && rule.falsepositives.length > 0
            ? [
                {
                  term: t('rules.fields.falsepositives'),
                  value: (
                    <ul className="flex flex-col gap-1">
                      {rule.falsepositives.map((fp) => (
                        <li key={fp}>{fp}</li>
                      ))}
                    </ul>
                  ),
                },
              ]
            : []),
        ]}
      />
    </Panel>
  );
}
