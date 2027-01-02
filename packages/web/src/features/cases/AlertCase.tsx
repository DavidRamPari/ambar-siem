/** On the page of an alert (S33): the case that it is in, or a way to put it in one. */
import type { Alert, CaseLink } from '@centinela/shared';
import { FolderPlus } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button } from '../../components/ui/Button';
import { Panel } from '../../components/ui/Panel';
import { useToasts } from '../../components/ui/toast-context';
import { useSingleFlight } from '../../lib/single-flight';
import { useCan } from '../auth/hooks';
import { useAddToCase, useNear } from './hooks';
import { casePath } from './links';
import { OpenCaseDrawer } from './OpenCaseDrawer';
import { CaseStateBadge } from './parts';
import { caseProblem } from './problem';

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

export function AlertCase({
  alert,
  inCase,
  real = alert.resolution === 'true_positive',
  keep,
}: {
  alert: Alert;
  inCase: CaseLink | null;
  /** Saves what is written of the alert, which goes before its case; false when it could not be. */
  keep: () => Promise<boolean>;
  /** Whether somebody says that it is an incident: chosen already, although not saved yet. */
  real?: boolean;
}) {
  const { t } = useTranslation();
  const can = useCan('analyst');
  if (inCase !== null) {
    return (
      <Panel title={t('cases.ofAlert.in', { number: inCase.number })}>
        <p className="flex flex-col gap-1.5">
          <Link to={casePath(inCase.id)} className={`font-semibold break-words ${LINK}`}>
            {inCase.title}
          </Link>
          <CaseStateBadge state={inCase.state} />
        </p>
      </Panel>
    );
  }
  // An alert that is closed is not worked on any more, unless it was an attack: what an attack
  // needs begins there (S54-02).
  if (!can || (alert.status === 'closed' && !real)) return null;
  return <NoCase alert={alert} real={real} keep={keep} />;
}

function NoCase({
  alert,
  real,
  keep,
}: {
  alert: Alert;
  real: boolean;
  keep: () => Promise<boolean>;
}) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const near = useNear(alert.id).data;
  const add = useAddToCase();
  const flight = useSingleFlight();
  const [opening, setOpening] = useState(false);
  const addTo = (id: string, number: number) =>
    flight.run(async () => {
      if (!(await keep())) return;
      await add.mutateAsync(
        { id, alertIds: [alert.id] },
        {
          onError: (error) =>
            push({ tone: 'error', title: t('cases.failed'), description: caseProblem(t, error) }),
        },
      );
      push({ title: t('cases.ofAlert.added', { number }) });
    });
  return (
    <Panel title={t(real ? 'cases.ofAlert.realTitle' : 'cases.ofAlert.title')}>
      <p className="text-fg">
        {near && near.alerts.length > 0
          ? t('cases.ofAlert.near', { count: near.alerts.length })
          : t('cases.ofAlert.none')}
      </p>
      {near && near.cases.length > 0 ? (
        <ul aria-label={t('cases.ofAlert.cases')} className="mt-3 flex flex-col">
          {near.cases.map(({ id, number, title }) => (
            <li
              key={id}
              className="flex items-start justify-between gap-3 border-t border-line py-2.5"
            >
              <Link to={casePath(id)} className={`min-w-0 break-words ${LINK}`}>
                {t('cases.numbered', { number, title })}
              </Link>
              <Button
                size="sm"
                loading={flight.busy}
                aria-label={t('cases.ofAlert.addTo', { number })}
                onClick={() => addTo(id, number)}
              >
                {t('cases.ofAlert.add')}
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
      <Button
        icon={FolderPlus}
        variant={real ? 'primary' : undefined}
        className="mt-3 w-fit"
        onClick={() => setOpening(true)}
      >
        {t('cases.open.title')}
      </Button>
      {opening ? (
        <OpenCaseDrawer alerts={[alert]} before={keep} onClose={() => setOpening(false)} />
      ) : null}
    </Panel>
  );
}
