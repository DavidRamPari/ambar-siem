/** What a rule leaves out here (S26), on its page, with the way to add to it. */
import type { RuleMeta } from '@centinela/shared';
import { Plus } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Panel } from '../../components/ui/Panel';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { Can } from '../auth/access';
import { ExceptionList } from './ExceptionList';
import { useExceptions } from './hooks';
import { NewExceptionDrawer } from './NewException';

export function RuleExceptions({ rule }: { rule: RuleMeta }) {
  const { t } = useTranslation();
  const [adding, setAdding] = useState(false);
  const exceptions = useExceptions({ ruleId: rule.id, state: 'active' });
  const items = exceptions.data?.items;
  return (
    <Panel title={t('exceptions.ofRule.title')}>
      {items === undefined ? (
        exceptions.isError ? (
          <ErrorState error={exceptions.error} onRetry={() => exceptions.refetch()} />
        ) : (
          <SkeletonLines lines={2} />
        )
      ) : items.length === 0 ? (
        <p className="text-fg">{t('exceptions.ofRule.none')}</p>
      ) : (
        <ExceptionList items={items} label={t('exceptions.ofRule.title')} ofRule />
      )}
      <Can role="analyst">
        <Button icon={Plus} className="mt-3.5 w-fit" onClick={() => setAdding(true)}>
          {t('exceptions.add')}
        </Button>
      </Can>
      {adding ? <NewExceptionDrawer rule={rule} onClose={() => setAdding(false)} /> : null}
    </Panel>
  );
}
