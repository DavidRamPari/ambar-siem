/**
 * What there is to do in a case (S36): what somebody wrote, and the steps of the guides of its
 * rules that somebody chose. Each one says who did it, and is never removed.
 */
import {
  MAX_TASK_LENGTH,
  MAX_TASK_NOTE_LENGTH,
  type CaseDetail,
  type CaseTask,
  type TaskState,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { ListChecks, MessageSquarePlus, Minus, Plus } from 'lucide-react';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Checkbox, TextArea, TextField } from '../../components/ui/Fields';
import { Panel } from '../../components/ui/Panel';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { useCan } from '../auth/hooks';
import { caseProblem } from '../cases/problem';
import { GuideStepsDrawer } from './GuideStepsDrawer';
import { groupsOf, progressOf } from './groups';
import { useCaseResponse } from './hooks';

export function CaseTasks({
  detail: { case: found, alerts, tasks },
}: {
  detail: Pick<CaseDetail, 'case' | 'alerts' | 'tasks'>;
}) {
  const { t } = useTranslation();
  const can = useCan('analyst');
  const [choosing, setChoosing] = useState(false);
  const working = can && found.state === 'open';
  if (tasks.length === 0 && !working) return null;
  return (
    <Panel
      title={t('cases.tasks.title')}
      aside={tasks.length === 0 ? null : t('cases.tasks.progress', progressOf(tasks))}
    >
      {tasks.length === 0 ? <p className="text-muted">{t('cases.tasks.empty')}</p> : null}
      <div className="flex flex-col gap-5">
        {groupsOf(tasks).map(({ guide, parts }) => (
          <Group key={guide?.ruleId ?? ''} title={guide?.title ?? null}>
            {parts.map(({ part, tasks: own }) => (
              <div key={part ?? ''}>
                {part === null ? null : (
                  <h4 className="mb-1 text-small text-muted">{t(`cases.tasks.parts.${part}`)}</h4>
                )}
                <ul className="flex flex-col">
                  {own.map((task) => (
                    <Task key={task.id} caseId={found.id} task={task} working={working} />
                  ))}
                </ul>
              </div>
            ))}
          </Group>
        ))}
      </div>
      {working ? (
        <NewTask
          caseId={found.id}
          first={tasks.length === 0}
          onChoose={alerts.length > 0 ? () => setChoosing(true) : undefined}
        />
      ) : null}
      {choosing ? <GuideStepsDrawer caseId={found.id} onClose={() => setChoosing(false)} /> : null}
    </Panel>
  );
}

/** The tasks of one guide under its name, or those that people wrote under none. */
function Group({ title, children }: { title: string | null; children: React.ReactNode }) {
  const { t } = useTranslation();
  const id = useId();
  if (title === null) return children;
  return (
    <section aria-labelledby={id} className="flex flex-col gap-3">
      <div>
        <h3 id={id} className="font-bold break-words text-fg">
          {t('cases.tasks.ofGuide', { title })}
        </h3>
        <p className="text-small text-muted">{t('cases.tasks.byAi')}</p>
      </div>
      {children}
    </section>
  );
}

function Task({ caseId, task, working }: { caseId: string; task: CaseTask; working: boolean }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { push } = useToasts();
  const textId = useId();
  const { changeTask } = useCaseResponse(caseId);
  const flight = useSingleFlight();
  const [saying, setSaying] = useState(false);
  /** What somebody said a moment ago, until the server has it: the box answers at once. */
  const [next, setNext] = useState<TaskState>();
  const { id, text, note, endedAt, endedBy } = task;
  const state = next ?? task.state;
  const end = (to: TaskState, said: string | null = null) =>
    flight.run(async () => {
      setNext(to);
      try {
        await changeTask.mutateAsync({ task: id, state: to, note: said });
        setSaying(false);
      } catch (error) {
        push({ tone: 'error', title: t('cases.failed'), description: caseProblem(t, error) });
      } finally {
        setNext(undefined);
      }
    });
  return (
    <li className="border-t border-line py-2">
      <div className="grid grid-cols-[18px_minmax(0,1fr)_auto] items-start gap-x-2.5">
        <span className="flex h-[1lh] items-center">
          {state === 'skipped' ? (
            <Minus aria-hidden="true" strokeWidth={2} className="size-4 text-muted" />
          ) : (
            <Checkbox
              id={textId}
              checked={state === 'done'}
              disabled={!working}
              onChange={() => end(state === 'done' ? 'open' : 'done')}
            />
          )}
        </span>
        <div className="min-w-0">
          {state === 'skipped' ? (
            <p className="break-words text-muted">{text}</p>
          ) : (
            <label
              htmlFor={textId}
              className={clsx(
                'block break-words',
                state === 'done' ? 'text-muted' : 'text-fg',
                working && 'cursor-pointer',
              )}
            >
              {text}
            </label>
          )}
          {note === null ? null : (
            <p className="mt-1 break-words whitespace-pre-wrap text-fg">{note}</p>
          )}
          {endedAt === null ? null : (
            <p className="text-small text-muted">
              {t(state === 'skipped' ? 'cases.tasks.skippedBy' : 'cases.tasks.doneBy', {
                by: endedBy,
                date: format.shortDateTime(endedAt),
              })}
            </p>
          )}
        </div>
        {!working || state === 'done' ? null : state === 'skipped' ? (
          <Button size="sm" variant="quiet" disabled={flight.busy} onClick={() => end('open')}>
            {t('cases.tasks.reopen')}
          </Button>
        ) : (
          <button
            type="button"
            aria-label={t('cases.tasks.moreOf', { text })}
            aria-expanded={saying}
            title={t('cases.tasks.more')}
            onClick={() => setSaying(!saying)}
            className="-my-1 grid size-8 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:bg-pressed"
          >
            <MessageSquarePlus aria-hidden="true" strokeWidth={1.75} className="size-4" />
          </button>
        )}
      </div>
      {saying && working && state === 'open' ? (
        <HowItEnded busy={flight.busy} onEnd={end} onCancel={() => setSaying(false)} />
      ) : null}
    </li>
  );
}

/** What came of a task, for whoever reads the case later. */
function HowItEnded({
  busy,
  onEnd,
  onCancel,
}: {
  busy: boolean;
  onEnd: (state: TaskState, note: string | null) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const [note, setNote] = useState('');
  const said = note.trim() === '' ? null : note.trim();
  return (
    <div className="mt-2 flex flex-col gap-2.5 pl-7">
      <TextArea
        autoFocus
        label={t('cases.tasks.note')}
        hint={t('cases.tasks.noteHint')}
        rows={2}
        maxLength={MAX_TASK_NOTE_LENGTH}
        value={note}
        readOnly={busy}
        onChange={(event) => setNote(event.target.value)}
      />
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="primary" disabled={busy} onClick={() => onEnd('done', said)}>
          {t('cases.tasks.done')}
        </Button>
        <Button size="sm" disabled={busy} onClick={() => onEnd('skipped', said)}>
          {t('cases.tasks.skip')}
        </Button>
        <Button size="sm" variant="quiet" onClick={onCancel}>
          {t('cases.cancel')}
        </Button>
      </div>
    </div>
  );
}

function NewTask({
  caseId,
  first,
  onChoose,
}: {
  caseId: string;
  /** There is none yet. */
  first: boolean;
  /** Opens the steps of the guides; absent when the case has no rule. */
  onChoose: (() => void) | undefined;
}) {
  const { t } = useTranslation();
  const { addTasks } = useCaseResponse(caseId);
  const flight = useSingleFlight();
  const [text, setText] = useState('');
  function submit(event: FormEvent) {
    event.preventDefault();
    if (text.trim() === '') return;
    flight.run(() => addTasks.mutateAsync({ text: text.trim() }, { onSuccess: () => setText('') }));
  }
  return (
    <form
      onSubmit={submit}
      className={clsx('flex flex-col gap-2', first ? 'mt-3' : 'mt-4 border-t border-line pt-4')}
      noValidate
    >
      <div className="flex flex-wrap items-end gap-2">
        <span className="min-w-0 flex-1 basis-64">
          <TextField
            label={t('cases.tasks.new')}
            value={text}
            maxLength={MAX_TASK_LENGTH}
            autoComplete="off"
            readOnly={flight.busy}
            onChange={(event) => setText(event.target.value)}
          />
        </span>
        <Button type="submit" icon={Plus} loading={flight.busy} disabled={text.trim() === ''}>
          {t('cases.tasks.add')}
        </Button>
        {onChoose ? (
          <Button icon={ListChecks} onClick={onChoose}>
            {t('cases.tasks.fromGuides')}
          </Button>
        ) : null}
      </div>
      {addTasks.isError ? <FormError>{caseProblem(t, addTasks.error)}</FormError> : null}
    </form>
  );
}
