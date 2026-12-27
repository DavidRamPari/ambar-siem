/** Asking for an action in a case (S36): which one, to what, and why. It sends nothing. */
import {
  MAX_ACTION_REASON_LENGTH,
  MAX_ENTITY_NAME_LENGTH,
  isTargetOf,
  type Action,
  type Alert,
} from '@centinela/shared';
import { Zap } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { SelectField, TextArea, TextField } from '../../components/ui/Fields';
import { useToasts } from '../../components/ui/toast-context';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { caseProblem } from '../cases/problem';
import { namesIn } from './groups';
import { useActions, useCaseResponse } from './hooks';

/** The button, when there is something to ask for. */
export function AskAction({ caseId, alerts }: { caseId: string; alerts: readonly Alert[] }) {
  const { t } = useTranslation();
  const [asking, setAsking] = useState(false);
  const actions = useActions().data?.items.filter(({ enabled }) => enabled) ?? [];
  const [first] = actions;
  if (first === undefined) return null;
  return (
    <>
      <Button icon={Zap} className="w-fit" onClick={() => setAsking(true)}>
        {t('cases.runs.ask')}
      </Button>
      {asking ? (
        <AskActionDrawer
          caseId={caseId}
          alerts={alerts}
          actions={actions}
          first={first}
          onClose={() => setAsking(false)}
        />
      ) : null}
    </>
  );
}

/** Stands for a target that the alerts of the case do not name. No name is empty. */
const ANOTHER = '';

function AskActionDrawer({
  caseId,
  alerts,
  actions,
  first,
  onClose,
}: {
  caseId: string;
  alerts: readonly Alert[];
  actions: readonly Action[];
  first: Action;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const { ask } = useCaseResponse(caseId);
  const flight = useSingleFlight();
  const [actionId, setActionId] = useState(first.id);
  const action = actions.find(({ id }) => id === actionId) ?? first;
  const names = namesIn(alerts, action.target);
  const [chosen, setChosen] = useState<string>();
  const [other, setOther] = useState('');
  const [reason, setReason] = useState('');
  const [invalid, setInvalid] = useState<'target' | 'address' | 'reason'>();
  const named = chosen !== undefined && names.includes(chosen) ? chosen : undefined;
  // The first of the case until somebody chooses, and what somebody writes when it has none.
  const value = chosen === ANOTHER ? ANOTHER : (named ?? names[0] ?? ANOTHER);
  const target = value === ANOTHER ? other.trim() : value;

  function submit(event: FormEvent) {
    event.preventDefault();
    const wrong =
      target === ''
        ? 'target'
        : !isTargetOf(action.target, target)
          ? action.target === 'address'
            ? 'address'
            : 'target'
          : reason.trim() === ''
            ? 'reason'
            : undefined;
    setInvalid(wrong);
    if (wrong !== undefined) return;
    flight.run(async () => {
      await ask.mutateAsync({ actionId: action.id, target, reason: reason.trim() });
      push({ title: t('cases.runs.new.done') });
      onClose();
    });
  }

  return (
    <Drawer narrow title={t('cases.runs.new.title')} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-1 flex-col gap-4" noValidate>
        <p className="text-fg">{t('cases.runs.new.explain')}</p>
        <div className="flex flex-col gap-1.5">
          <SelectField
            label={t('cases.runs.new.action')}
            value={action.id}
            onChange={(event) => setActionId(event.target.value)}
            options={actions.map(({ id, name }) => ({ value: id, label: name }))}
          />
          {action.description === '' ? null : (
            <p className="break-words text-fg">{action.description}</p>
          )}
          <p className="text-small text-muted">
            {t(`cases.runs.new.approvers.${action.approvers}`)}
          </p>
        </div>
        {names.length === 0 ? null : (
          <SelectField
            label={t(`cases.runs.new.target.${action.target}`)}
            value={value}
            onChange={(event) => setChosen(event.target.value)}
            options={[
              ...names.map((name) => ({ value: name, label: name })),
              { value: ANOTHER, label: t('cases.runs.new.another') },
            ]}
          />
        )}
        {value === ANOTHER ? (
          <TextField
            mono
            label={
              names.length === 0
                ? t(`cases.runs.new.target.${action.target}`)
                : t('cases.runs.new.which')
            }
            value={other}
            maxLength={MAX_ENTITY_NAME_LENGTH}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={invalid === 'target' || invalid === 'address' || undefined}
            onChange={(event) => setOther(event.target.value)}
          />
        ) : null}
        <TextArea
          label={t('cases.runs.new.reason')}
          hint={t('cases.runs.new.reasonHint')}
          rows={3}
          maxLength={MAX_ACTION_REASON_LENGTH}
          value={reason}
          aria-invalid={invalid === 'reason' || undefined}
          onChange={(event) => setReason(event.target.value)}
        />
        {invalid !== undefined ? (
          <FormError>{t(`cases.runs.new.invalid.${invalid}`)}</FormError>
        ) : ask.isError ? (
          <FormError>{caseProblem(t, ask.error)}</FormError>
        ) : null}
        <DrawerFooter>
          <div className="flex flex-wrap justify-between gap-2">
            <Button onClick={onClose}>{t('cases.cancel')}</Button>
            <Button type="submit" variant="primary" icon={Zap} loading={flight.busy}>
              {t('cases.runs.new.submit')}
            </Button>
          </div>
        </DrawerFooter>
      </form>
    </Drawer>
  );
}
