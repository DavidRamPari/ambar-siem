/** "What to do now" of a case (S33): who has it, and how it ends. */
import {
  MAX_CASE_TEXT_LENGTH,
  CASE_RESOLUTIONS,
  RESOLUTIONS,
  type Alert,
  type Case,
  type CaseResolution,
} from '@centinela/shared';
import { CircleCheckBig, Hand, RotateCcw } from 'lucide-react';
import { useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { SelectField, TextArea } from '../../components/ui/Fields';
import { Panel } from '../../components/ui/Panel';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { LookOnly } from '../auth/access';
import { FormError } from '../auth/FormError';
import { useCan, useSession } from '../auth/hooks';
import { AskAction } from '../response/AskAction';
import { useCaseActions, useCasePeople } from './hooks';
import { personName } from './links';
import { Owner } from './parts';
import { caseProblem } from './problem';

export function CaseWork({
  found,
  alerts,
  lastEntry,
  openTasks,
}: {
  found: Case;
  alerts: readonly Alert[];
  /** The last thing that was done in it, of what is on the page. */
  lastEntry: string | undefined;
  /** How many of its tasks nobody has done. */
  openTasks: number;
}) {
  const { t } = useTranslation();
  const can = useCan('analyst');
  const box = useRef<HTMLDivElement>(null);
  // What somebody pressed goes away with what it did. The keyboard goes on from here.
  const goOn = () => box.current?.focus();
  return (
    <Panel title={t(found.state === 'open' ? 'cases.work.title' : 'cases.work.endedTitle')}>
      <div
        ref={box}
        tabIndex={-1}
        className="flex flex-col gap-4 rounded-control focus-visible:outline-none"
      >
        {!can ? (
          <>
            <p className="flex flex-wrap gap-x-2">
              <span className="text-muted">{t('cases.owner')}</span>
              <Owner owner={found.owner} />
            </p>
            {found.state === 'closed' ? <Ended found={found} /> : null}
            <LookOnly role="analyst" />
          </>
        ) : found.state === 'open' ? (
          <>
            <WhoHasIt found={found} onTaken={goOn} />
            <AskAction caseId={found.id} alerts={alerts} />
            <CloseForm found={found} lastEntry={lastEntry} openTasks={openTasks} onClosed={goOn} />
          </>
        ) : (
          <>
            <Ended found={found} />
            <Reopen id={found.id} onReopened={goOn} />
          </>
        )}
      </div>
    </Panel>
  );
}

function WhoHasIt({ found, onTaken }: { found: Case; onTaken: () => void }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const own = useSession().data?.id;
  const people = useCasePeople().data?.items ?? [];
  const { update } = useCaseActions(found.id);
  const flight = useSingleFlight();
  const { owner } = found;
  const give = (ownerId: string | null, onDone?: () => void) =>
    flight.run(async () => {
      await update.mutateAsync(
        { ownerId },
        {
          onError: (error) =>
            push({ tone: 'error', title: t('cases.failed'), description: caseProblem(t, error) }),
        },
      );
      onDone?.();
    });
  return (
    <div className="flex flex-col gap-2.5">
      <SelectField
        label={t('cases.owner')}
        value={owner?.id ?? ''}
        disabled={flight.busy}
        onChange={(event) => give(event.target.value === '' ? null : event.target.value)}
        options={[
          // Somebody who has it still, and cannot have others any more.
          ...(owner !== null && !people.some(({ id }) => id === owner.id)
            ? [{ value: owner.id, label: personName(owner) }]
            : []),
          ...people.map((person) => ({
            value: person.id,
            label:
              person.id === own
                ? t('cases.personMe', { name: personName(person) })
                : personName(person),
          })),
          { value: '', label: t('cases.nobody') },
        ]}
      />
      {own === undefined || owner?.id === own ? null : (
        <Button
          icon={Hand}
          className="w-fit"
          disabled={flight.busy}
          onClick={() => give(own, onTaken)}
        >
          {t('cases.work.take')}
        </Button>
      )}
    </div>
  );
}

function CloseForm({
  found,
  lastEntry,
  openTasks,
  onClosed,
}: {
  found: Case;
  lastEntry: string | undefined;
  openTasks: number;
  onClosed: () => void;
}) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const { close } = useCaseActions(found.id);
  const flight = useSingleFlight();
  const [resolution, setResolution] = useState<CaseResolution | ''>('');
  const [summary, setSummary] = useState('');
  // Where the case was when somebody began to write how it ended. What others do in it from then
  // on is on the page, and whoever writes may not have looked up (S55).
  const [begunAt, setBegunAt] = useState<string>();
  const [missing, setMissing] = useState(false);
  // One with alerts was not opened by mistake: it ends as they do.
  const ways = found.alerts === 0 ? CASE_RESOLUTIONS : RESOLUTIONS;
  function submit(event: FormEvent) {
    event.preventDefault();
    const text = summary.trim();
    setMissing(resolution === '' || text === '');
    if (resolution === '' || text === '') return;
    flight.run(async () => {
      // The form goes away with the case closed, and what is said must not go with it.
      await close.mutateAsync(
        { resolution, summary: text, seen: begunAt ?? lastEntry },
        { onError: () => setBegunAt(undefined) },
      );
      push({ title: t('cases.work.closed', { number: found.number }) });
      onClosed();
    });
  }
  return (
    <form onSubmit={submit} className="flex flex-col gap-3.5 border-t border-line pt-4" noValidate>
      <SelectField
        label={t('cases.work.resolution')}
        value={resolution}
        onChange={(event) =>
          setResolution(ways.find((value) => value === event.target.value) ?? '')
        }
        options={[
          { value: '', label: t('cases.work.choose') },
          ...ways.map((value) => ({ value, label: t(`resolutionsExplained.${value}`) })),
        ]}
      />
      <TextArea
        label={t('cases.work.summary')}
        hint={t('cases.work.summaryHint')}
        rows={4}
        maxLength={MAX_CASE_TEXT_LENGTH}
        value={summary}
        onChange={(event) => {
          setBegunAt((before) => before ?? lastEntry);
          setSummary(event.target.value);
        }}
      />
      {missing ? (
        <FormError>{t('cases.work.missing')}</FormError>
      ) : close.isError ? (
        <FormError>{caseProblem(t, close.error)}</FormError>
      ) : null}
      <Button type="submit" icon={CircleCheckBig} className="w-full" loading={flight.busy}>
        {t('cases.work.close')}
      </Button>
      {found.openAlerts > 0 ? (
        <p className="text-small text-muted">
          {t('cases.work.closesAlerts', { count: found.openAlerts })}
        </p>
      ) : null}
      {openTasks > 0 ? (
        <p className="text-small text-muted">{t('cases.tasks.open', { count: openTasks })}</p>
      ) : null}
    </form>
  );
}

function Ended({ found }: { found: Case }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (found.closedAt === null || found.resolution === null) return null;
  return (
    <div className="flex flex-col gap-2">
      <p className="font-bold text-fg">{t(`resolutions.${found.resolution}`)}</p>
      <p className="break-words whitespace-pre-wrap text-fg">{found.summary}</p>
      <p className="text-small text-muted">
        {t('cases.work.ended', { by: found.closedBy, date: format.shortDateTime(found.closedAt) })}
      </p>
    </div>
  );
}

function Reopen({ id, onReopened }: { id: string; onReopened: () => void }) {
  const { t } = useTranslation();
  const { reopen } = useCaseActions(id);
  const flight = useSingleFlight();
  return (
    <>
      <Button
        icon={RotateCcw}
        className="w-full"
        loading={flight.busy}
        onClick={() =>
          flight.run(async () => {
            await reopen.mutateAsync();
            onReopened();
          })
        }
      >
        {t('cases.work.reopen')}
      </Button>
      {reopen.isError ? <FormError>{caseProblem(t, reopen.error)}</FormError> : null}
    </>
  );
}
