import type { Entities } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { None } from '../../components/ui/None';
import { Truncate } from '../../components/ui/Truncate';

/**
 * Compact entity summary for tables: the first address, which is the one of whoever attacks (S54),
 * or the first user, and how many there are besides. Two of them were wider than their column, and
 * what was cut was the number. Monospaced like every address and account in the dashboard
 * (DESIGN.md §3). Text only.
 */
export function EntitySummary({ entities }: { entities: Entities }) {
  const { t } = useTranslation();
  const [first, ...others] = [...entities.ips, ...entities.users];
  if (first === undefined) return <None feminine />;
  const isAll = !entities.more?.some((list) => list !== 'hosts');
  return (
    <span className="flex items-baseline gap-2">
      <Truncate mono text={first} className="max-w-[9rem]" />
      {others.length > 0 ? (
        <span title={others.slice(0, 20).join(', ')} className="shrink-0 text-small text-muted">
          <span aria-hidden="true">
            +{others.length}
            {isAll ? '' : '…'}
          </span>
          <span className="sr-only">
            {t(isAll ? 'common.more' : 'common.moreThan', { value: others.length })}
          </span>
        </span>
      ) : null}
    </span>
  );
}
