import type { Entities } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { None } from '../../components/ui/None';
import { Truncate } from '../../components/ui/Truncate';

/**
 * Compact entity summary for tables: addresses first, then users, monospaced like every
 * address and account in the dashboard (DESIGN.md §3). Text only.
 */
export function EntitySummary({ entities }: { entities: Entities }) {
  const { t } = useTranslation();
  const items = [...entities.ips, ...entities.users];
  if (items.length === 0) return <None feminine />;
  const shown = items.slice(0, 2).join(', ');
  const more = items.length > 2 ? ` ${t('common.more', { value: items.length - 2 })}` : '';
  return <Truncate mono text={`${shown}${more}`} className="max-w-[17rem]" />;
}
