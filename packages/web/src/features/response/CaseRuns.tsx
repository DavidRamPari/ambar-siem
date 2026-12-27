/**
 * The actions that somebody asked for in a case (S36): what each one does and to what, who asks
 * for it and why, and how it went. Whoever approves one sees here all that is going to be sent.
 */
import {
  MAX_ACTION_REASON_LENGTH,
  type ActionRun,
  type AddressFacts,
  type Case,
} from '@centinela/shared';
import { Check } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button } from '../../components/ui/Button';
import { TextArea } from '../../components/ui/Fields';
import { Panel } from '../../components/ui/Panel';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useCan, useSession } from '../auth/hooks';
import { caseProblem } from '../cases/problem';
import { useCountryName } from '../entities/country-name';
import { entityPath } from '../entities/links';
import { inTurn } from './groups';
import { useCaseResponse } from './hooks';
import { RunStateLine, WhyNotDone } from './parts';

export function CaseRuns({ found, runs }: { found: Case; runs: readonly ActionRun[] }) {
  const { t } = useTranslation();
  const can = useCan('analyst');
  if (runs.length === 0) return null;
  const { waitingActions: count } = found;
  return (
    <Panel
      title={t('cases.runs.title')}
      aside={count === 0 ? null : t('cases.runs.waiting', { count })}
    >
      <ul className="flex flex-col">
        {inTurn(runs).map((run) => (
          <li
            key={run.id}
            className="border-t border-line py-3 first:border-t-0 first:pt-0 last:pb-0"
          >
            <Run run={run} />
            {run.state === 'waiting' && can && found.state === 'open' ? (
              <Decide caseId={found.id} run={run} />
            ) : null}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function Run({ run }: { run: ActionRun }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { action, target, state, reason, note, error } = run;
  const date = (iso: string) => format.shortDateTime(iso);
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h3 className="min-w-0 break-words text-fg">
          <span className="font-bold">{action.name}</span>{' '}
          <Link
            to={entityPath(target.kind, target.name)}
            className="font-mono text-link underline decoration-transparent underline-offset-3 [overflow-wrap:anywhere] hover:decoration-link"
          >
            {target.name}
          </Link>
        </h3>
        <RunStateLine state={state} />
      </div>
      <Facts run={run} />
      <Ours run={run} />
      {state === 'waiting' && action.description !== '' ? (
        <p className="break-words text-fg">{action.description}</p>
      ) : null}
      <p className="rounded-control border border-line bg-bg px-3 py-2 break-words whitespace-pre-wrap text-fg">
        {reason}
      </p>
      {(state === 'failed' || state === 'sending') && error !== null ? (
        <p className="border-l-2 border-warn py-1 pl-3 text-fg">
          <WhyNotDone host={action.host} error={error} />{' '}
          {t(state === 'failed' ? 'cases.runs.byHand' : 'cases.runs.again')}
        </p>
      ) : null}
      {state === 'rejected' && note !== null ? (
        <p className="border-l-2 border-line-strong pl-3 break-words whitespace-pre-wrap text-fg">
          {note}
        </p>
      ) : null}
      <p className="flex flex-wrap gap-x-4 text-small text-muted">
        <span>{t('cases.runs.asked', { by: run.askedBy, date: date(run.askedAt) })}</span>
        {run.decidedAt === null ? null : (
          <span>
            {t(state === 'rejected' ? 'cases.runs.rejected' : 'cases.runs.approved', {
              by: run.decidedBy,
              date: date(run.decidedAt),
            })}
          </span>
        )}
      </p>
    </div>
  );
}

/** What is known of the target, so that nobody blocks their own router. */
function Facts({ run: { target, named, about } }: { run: ActionRun }) {
  const { t } = useTranslation();
  const countryOf = useCountryName();
  const placeOf = ({ country, network }: AddressFacts): string[] => {
    if (country !== null) return [countryOf(country)];
    return network === 'public' ? [] : [t(`entities.networks.${network}`).toLowerCase()];
  };
  const facts = [
    ...(about === null || about.importance === 'normal'
      ? []
      : [t(`entities.importanceTag.${about.importance}`).toLowerCase()]),
    ...(about?.owner ? [t('reports.case.ofOwner', { owner: about.owner })] : []),
    ...(target.kind === 'address' && about?.address ? placeOf(about.address) : []),
    ...(named ? [] : [t('cases.runs.unnamed')]),
  ];
  return facts.length === 0 ? null : <p className="text-small text-muted">{facts.join(', ')}</p>;
}

/** Said while there is time: the address is the one that people of the team come from (S56). */
function Ours({ run: { state, signedIn } }: { run: ActionRun }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (state !== 'waiting' || signedIn === null) return null;
  return (
    <p className="border-l-2 border-warn py-1 pl-3 text-fg">
      {t('cases.runs.ours', {
        count: signedIn.people,
        time: format.relative(signedIn.lastAt),
      })}
    </p>
  );
}

/** Yes or no. Whoever asked can only take it back, when somebody else has to approve it. */
function Decide({ caseId, run }: { caseId: string; run: ActionRun }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { push } = useToasts();
  const own = useSession().data?.username === run.askedBy;
  const { approve, reject } = useCaseResponse(caseId);
  const flight = useSingleFlight();
  const [saying, setSaying] = useState(false);
  const [note, setNote] = useState('');
  const decide = (work: () => Promise<unknown>) =>
    flight.run(async () => {
      try {
        await work();
      } catch (error) {
        push({ tone: 'error', title: t('cases.failed'), description: caseProblem(t, error) });
      }
    });
  const no = () =>
    decide(() =>
      reject.mutateAsync({ run: run.id, note: note.trim() === '' ? null : note.trim() }),
    );
  const mine = own && run.action.approvers === 'other';
  return (
    <div className="mt-2.5 flex flex-col gap-2.5">
      {saying ? (
        <TextArea
          autoFocus
          label={t('cases.runs.why')}
          hint={t('cases.runs.whyHint')}
          rows={2}
          maxLength={MAX_ACTION_REASON_LENGTH}
          value={note}
          readOnly={flight.busy}
          onChange={(event) => setNote(event.target.value)}
        />
      ) : (
        <p className="text-small text-muted">
          {mine ? t('cases.runs.own') : t('cases.runs.host', { host: run.action.host })}{' '}
          {t('cases.runs.until', { date: format.shortDateTime(run.expiresAt) })}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        {saying ? (
          <>
            <Button variant="danger" loading={flight.busy} onClick={no}>
              {t('cases.runs.reject')}
            </Button>
            <Button variant="quiet" onClick={() => setSaying(false)}>
              {t('cases.runs.cancel')}
            </Button>
          </>
        ) : (
          <>
            {mine ? null : (
              <Button
                variant="primary"
                icon={Check}
                loading={flight.busy}
                onClick={() => decide(() => approve.mutateAsync(run.id))}
              >
                {t('cases.runs.approve')}
              </Button>
            )}
            <Button
              disabled={flight.busy}
              // Whoever asked and thought again has nobody to explain it to.
              onClick={own ? no : () => setSaying(true)}
            >
              {own ? t('cases.runs.takeBack') : t('cases.runs.reject')}
            </Button>
          </>
        )}
      </div>
    </div>
  );
}
