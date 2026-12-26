/** On the page of an alert: when it is something normal, the way to stop hearing of it (S26). */
import type { Alert } from '@centinela/shared';
import { BellOff } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Panel } from '../../components/ui/Panel';
import { NewExceptionDrawer } from './NewException';
import { useTitles } from '../rules/titles';

export function AlertException({ alert }: { alert: Alert }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const [adding, setAdding] = useState(false);
  return (
    <Panel title={t('exceptions.ofAlert.title')}>
      <p className="text-fg">{t('exceptions.ofAlert.text')}</p>
      <Button icon={BellOff} className="mt-3 w-fit" onClick={() => setAdding(true)}>
        {t('exceptions.add')}
      </Button>
      {adding ? (
        <NewExceptionDrawer
          rule={{ id: alert.ruleId, title: titles.ofAlert(alert) }}
          alertId={alert.id}
          onClose={() => setAdding(false)}
        />
      ) : null}
    </Panel>
  );
}
