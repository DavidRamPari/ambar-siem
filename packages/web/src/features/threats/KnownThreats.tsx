/**
 * What the lists of threat indicators say now of the addresses, names and files of an alert, or
 * of an address (S27). A list is written by somebody else: all of it renders as text, and a link
 * only when it is one of the web.
 */
import type { KnownThreat } from '@centinela/shared';
import { ShieldAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Breakable } from '../../components/ui/Breakable';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { useFormat } from '../../lib/format';

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

export function KnownThreats({ threats }: { threats: readonly KnownThreat[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (threats.length === 0) return null;
  return (
    <ul className="flex flex-col gap-2" aria-label={t('threats.known.label')}>
      {threats.map((threat) => (
        <li
          key={`${threat.list.id} ${threat.kind} ${threat.value} ${threat.seen}`}
          className="flex items-start gap-2.5"
        >
          <ShieldAlert
            aria-hidden="true"
            strokeWidth={2}
            className="mt-0.5 size-4 shrink-0 text-sev-high"
          />
          <span className="min-w-0">
            <strong className="font-mono font-bold">
              <Breakable text={threat.seen} />
            </strong>{' '}
            {threat.seen === threat.value
              ? t('threats.known.isIn')
              : t(`threats.known.under.${threat.kind === 'domain' ? 'domain' : 'address'}`, {
                  value: threat.value,
                })}{' '}
            <Link to="/threats" className={LINK}>
              {threat.list.name}
            </Link>
            {threat.note === null ? '.' : `: ${threat.note}`}{' '}
            <span className="text-small text-muted">
              {t('threats.known.since', { date: format.date(threat.addedAt) })}
              {threat.link === null ? null : (
                <>
                  {' '}
                  <ExternalLink href={threat.link}>{t('threats.known.more')}</ExternalLink>
                </>
              )}
            </span>
          </span>
        </li>
      ))}
    </ul>
  );
}
