/** The steps of the guides of a case, to choose those that are tasks of it (S36). */
import {
  GUIDE_PARTS,
  MAX_NEW_TASKS,
  type CaseGuides,
  type GuidePart,
  type GuideStep,
} from '@centinela/shared';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { LevelPips } from '../../components/ui/Badges';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { Checkbox } from '../../components/ui/Fields';
import { LoadingRegion, SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { caseProblem } from '../cases/problem';
import { useCaseGuides, useCaseResponse } from './hooks';

type Guide = CaseGuides['items'][number];
type Step = Guide['steps'][number];

const keyOf = (ruleId: string, { part, index }: Pick<Step, 'part' | 'index'>) =>
  `${ruleId} ${part} ${index}`;

export function GuideStepsDrawer({ caseId, onClose }: { caseId: string; onClose: () => void }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.resolvedLanguage === 'es' ? 'es' : 'en';
  const guides = useCaseGuides(caseId, lang);
  const { addTasks } = useCaseResponse(caseId);
  const flight = useSingleFlight();
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const items = guides.data?.items;
  const steps: GuideStep[] = (items ?? []).flatMap(({ ruleId, steps: all }) =>
    all
      .filter((step) => !step.added && chosen.has(keyOf(ruleId, step)))
      .map(({ part, index }) => ({ ruleId, part, index })),
  );
  function choose(keys: readonly string[], on: boolean) {
    const next = new Set(chosen);
    for (const key of keys) {
      if (on) next.add(key);
      else next.delete(key);
    }
    setChosen(next);
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    if (steps.length === 0) return;
    flight.run(async () => {
      await addTasks.mutateAsync({ steps: steps.slice(0, MAX_NEW_TASKS), lang });
      onClose();
    });
  }
  return (
    <Drawer title={t('cases.tasks.guides.title')} onClose={onClose}>
      {items === undefined ? (
        guides.isError ? (
          <ErrorState error={guides.error} onRetry={() => guides.refetch()} />
        ) : (
          <LoadingRegion label={t('cases.tasks.guides.loading')}>
            <SkeletonLines lines={10} />
          </LoadingRegion>
        )
      ) : items.length === 0 ? (
        <p className="text-fg">{t('cases.tasks.guides.none')}</p>
      ) : (
        <form onSubmit={submit} className="flex flex-1 flex-col gap-6" noValidate>
          <p className="text-fg">
            {t('cases.tasks.guides.explain')}{' '}
            <span className="text-muted">{t('cases.tasks.guides.byAi')}</span>
          </p>
          {items.map((guide) => (
            <GuideOf key={guide.ruleId} guide={guide} chosen={chosen} onChoose={choose} />
          ))}
          {addTasks.isError ? <FormError>{caseProblem(t, addTasks.error)}</FormError> : null}
          <DrawerFooter>
            <div className="flex justify-between gap-2">
              <Button onClick={onClose}>{t('cases.cancel')}</Button>
              <Button
                type="submit"
                variant="primary"
                loading={flight.busy}
                disabled={steps.length === 0}
              >
                {steps.length === 0
                  ? t('cases.tasks.guides.submit')
                  : t('cases.tasks.guides.submitSome', { count: steps.length })}
              </Button>
            </div>
          </DrawerFooter>
        </form>
      )}
    </Drawer>
  );
}

function GuideOf({
  guide: { ruleId, title, level, steps },
  chosen,
  onChoose,
}: {
  guide: Guide;
  chosen: ReadonlySet<string>;
  onChoose: (keys: readonly string[], on: boolean) => void;
}) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="flex flex-col gap-4">
      <h3 id={id} className="flex items-baseline gap-2 text-lead font-bold text-fg">
        <LevelPips level={level} />
        <span className="min-w-0 break-words">{title}</span>
      </h3>
      {GUIDE_PARTS.map((part) => {
        const own = steps.filter((step) => step.part === part);
        return own.length === 0 ? null : (
          <Part
            key={part}
            part={part}
            ruleId={ruleId}
            steps={own}
            chosen={chosen}
            onChoose={onChoose}
          />
        );
      })}
    </section>
  );
}

function Part({
  part,
  ruleId,
  steps,
  chosen,
  onChoose,
}: {
  part: GuidePart;
  ruleId: string;
  steps: readonly Step[];
  chosen: ReadonlySet<string>;
  onChoose: (keys: readonly string[], on: boolean) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const open = steps.filter(({ added }) => !added).map((step) => keyOf(ruleId, step));
  const count = open.filter((key) => chosen.has(key)).length;
  const all = open.length > 0 && count === open.length;
  return (
    <fieldset aria-labelledby={id} className="min-w-0">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 pb-1.5">
        <span id={id} className="font-semibold text-fg">
          {t(`cases.tasks.parts.${part}`)}
        </span>
        {open.length > 1 ? (
          <Checkbox
            label={t('cases.tasks.guides.all')}
            checked={all}
            indeterminate={!all && count > 0}
            onChange={() => onChoose(open, !all)}
          />
        ) : null}
      </div>
      {steps.map((step) => (
        <StepBox
          key={step.index}
          step={step}
          checked={step.added || chosen.has(keyOf(ruleId, step))}
          onChange={(on) => onChoose([keyOf(ruleId, step)], on)}
        />
      ))}
    </fieldset>
  );
}

function StepBox({
  step,
  checked,
  onChange,
}: {
  step: Step;
  checked: boolean;
  onChange: (on: boolean) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="grid grid-cols-[18px_minmax(0,1fr)] gap-x-2.5 border-t border-line py-2">
      <span className="flex h-[1lh] items-center">
        <Checkbox
          id={id}
          checked={checked}
          disabled={step.added}
          onChange={() => onChange(!checked)}
        />
      </span>
      <label htmlFor={id} className="max-w-[80ch] min-w-0 cursor-pointer break-words text-fg">
        {step.text}
        {step.added ? (
          <span className="block text-small text-muted">{t('cases.tasks.guides.added')}</span>
        ) : null}
      </label>
    </div>
  );
}
