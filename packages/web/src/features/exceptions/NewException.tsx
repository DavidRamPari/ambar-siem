/**
 * The assistant that writes an exception (S26), opened from an alert, from a rule or from the
 * rules that make the most noise. What can be asked for comes from an alert of the rule, so
 * nobody has to know the names of its fields, and what the exception would have done with the
 * alerts of the last month is said while it is written.
 *
 * What the event says is attacker-controlled: it is written as text.
 */
import {
  EXCEPTION_REACH_DAYS,
  MAX_EVERY_RULE_DAYS,
  MAX_EXCEPTION_CONDITIONS,
  MAX_EXCEPTION_REASON_LENGTH,
  MAX_EXCEPTION_VALUE_LENGTH,
  exceptionValueProblem,
  type ExceptionBody,
  type ExceptionKind,
  type ExceptionReach,
  type ExceptionReachBody,
  type NoiseRule,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { ChevronRight, CircleAlert, LoaderCircle, Plus, TriangleAlert } from 'lucide-react';
import { useId, useState, type ChangeEvent, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { Checkbox, SelectField, TextArea, TextField } from '../../components/ui/Fields';
import { ErrorState, LoadingState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useTitles } from '../rules/titles';
import {
  choicesOf,
  conditionOf,
  draftOf,
  draftsOfRepeated,
  isWhole,
  isWrittenByAnybody,
  kindsFor,
  type Choice,
  type Choices,
  type Draft,
} from './choices';
import { useCreateException, useExample, useReach } from './hooks';

const DAYS = [7, 30, 90, 365] as const;
/** What the alerts that it closes are. Nearly always it is written for what is normal here. */
const CLOSE_AS = ['benign', 'false_positive'] as const satisfies ReadonlyArray<
  ExceptionBody['closeAs']
>;

interface NewExceptionProps {
  rule: { id: string; title: string };
  /** The alert it is for; without it, the newest of the rule is the example. */
  alertId?: string | undefined;
  /** What repeats in most of its alerts, which comes ticked. */
  often?: NoiseRule['often'] | undefined;
  onClose: () => void;
}

export function NewExceptionDrawer({ rule, alertId, often = [], onClose }: NewExceptionProps) {
  const { t } = useTranslation();
  const example = useExample(rule.id, alertId);
  const titles = useTitles();
  const correlation = example.data?.alert.ruleType === 'correlation';
  return (
    <Drawer
      narrow
      eyebrow={t('exceptions.new.eyebrow')}
      title={t('exceptions.new.title')}
      head={<p className="mt-1 text-small text-muted">{titles.ofRule(rule)}</p>}
      onClose={onClose}
    >
      {example.data !== undefined || example.none ? (
        <ExceptionForm
          rule={rule}
          choices={example.data ? choicesOf(example.data) : { first: [], others: [] }}
          correlation={correlation}
          alertId={alertId}
          often={often}
          onClose={onClose}
        />
      ) : example.error ? (
        <ErrorState error={example.error} />
      ) : (
        <LoadingState />
      )}
    </Drawer>
  );
}

function ExceptionForm({
  rule,
  choices,
  correlation,
  alertId,
  often,
  onClose,
}: {
  rule: { id: string; title: string };
  choices: Choices;
  correlation: boolean;
  alertId: string | undefined;
  often: NoiseRule['often'];
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const { push } = useToasts();
  const create = useCreateException();
  const flight = useSingleFlight();
  /** By the field of the choice they come from; those written by hand, by a number. */
  const [drafts, setDrafts] = useState<ReadonlyMap<string, Draft>>(() =>
    choices.first.length === 0 && !correlation
      ? new Map([['0', { field: '', kind: 'is', value: '' }]])
      : draftsOfRepeated(choices, often),
  );
  const [everyRule, setEveryRule] = useState(false);
  const [reason, setReason] = useState('');
  const [days, setDays] = useState<number>(90);
  const [closeOpen, setCloseOpen] = useState(false);
  const [closeAs, setCloseAs] = useState<(typeof CLOSE_AS)[number]>('benign');
  const [tried, setTried] = useState(false);

  const set = (key: string, draft: Draft | null) =>
    setDrafts((current) => {
      const next = new Map(current);
      if (draft === null) next.delete(key);
      else next.set(key, draft);
      return next;
    });

  const written = [...drafts.values()];
  const whole = written.length > 0 && written.every(isWhole);
  const body: ExceptionReachBody | null = whole
    ? {
        ruleId: everyRule ? null : rule.id,
        conditions: written.map(conditionOf),
        ...(alertId !== undefined && { alertId }),
      }
    : null;
  const reach = useReach(body);
  const known = whole && reach.current ? reach.data : undefined;
  const open = known?.open ?? 0;
  /** Those that it would close besides the alert that it is written from. */
  const others = known?.own ? open - 1 : open;
  const byHand = [...drafts.keys()].filter((key) => /^\d+$/.test(key));

  function submit(event: FormEvent) {
    event.preventDefault();
    if (body === null || reason.trim() === '') {
      setTried(true);
      return;
    }
    flight.run(() =>
      create.mutateAsync(
        { ...body, reason, days, closeOpen: closeOpen && open > 0, closeAs },
        {
          onSuccess: ({ exception, closed }) => {
            push({
              title: t('exceptions.new.created'),
              description: [
                t('exceptions.new.createdUntil', { date: format.date(exception.until) }),
                ...(closed > 0
                  ? [
                      t('exceptions.new.createdClosed', {
                        count: closed,
                        value: format.number(closed),
                      }),
                    ]
                  : []),
              ].join(' '),
            });
            onClose();
          },
        },
      ),
    );
  }

  const choice = (item: Choice) => (
    <ChoiceRow
      key={item.field}
      choice={item}
      draft={drafts.get(item.field)}
      full={drafts.size >= MAX_EXCEPTION_CONDITIONS}
      onChange={(draft) => set(item.field, draft)}
    />
  );
  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-5" noValidate>
      <fieldset className="flex min-w-0 flex-col gap-2">
        <legend className="mb-1.5 text-small text-muted">
          {t(correlation ? 'exceptions.new.introCorrelation' : 'exceptions.new.intro')}
        </legend>
        {choices.first.length > 0 ? (
          <ul className="flex flex-col divide-y divide-line rounded-control border border-line">
            {choices.first.map(choice)}
          </ul>
        ) : (
          <p className="text-fg">{t('exceptions.new.noExample')}</p>
        )}
        {choices.others.length > 0 ? (
          <details className="group">
            <summary className="flex w-fit cursor-pointer list-none items-center gap-1.5 rounded-control py-1.5 pr-2 text-small font-semibold text-fg hover:bg-hover [&::-webkit-details-marker]:hidden">
              <ChevronRight
                aria-hidden="true"
                strokeWidth={2}
                className="size-4 transition-transform duration-100 group-open:rotate-90"
              />
              {t('exceptions.new.others', { count: choices.others.length })}
            </summary>
            <ul className="mt-1.5 flex flex-col divide-y divide-line rounded-control border border-line">
              {choices.others.map(choice)}
            </ul>
          </details>
        ) : null}
        {byHand.map((key) => (
          <HandRow
            key={key}
            draft={drafts.get(key) ?? { field: '', kind: 'is', value: '' }}
            onChange={(draft) => set(key, draft)}
          />
        ))}
        {correlation || drafts.size >= MAX_EXCEPTION_CONDITIONS ? null : (
          <Button
            variant="quiet"
            size="sm"
            icon={Plus}
            className="w-fit"
            onClick={() =>
              set(String(Math.max(-1, ...byHand.map(Number)) + 1), {
                field: '',
                kind: 'is',
                value: '',
              })
            }
          >
            {t('exceptions.new.byHand')}
          </Button>
        )}
      </fieldset>

      <Reach
        chosen={written.length > 0}
        whole={whole}
        reach={known}
        failed={whole && reach.current && reach.isError}
        everyRule={everyRule}
        weak={whole && written.every(({ field }) => isWrittenByAnybody(field))}
      />

      <TextArea
        label={t('exceptions.new.reason')}
        hint={t('exceptions.new.reasonHint')}
        rows={2}
        maxLength={MAX_EXCEPTION_REASON_LENGTH}
        value={reason}
        onChange={(event) => setReason(event.target.value)}
        aria-invalid={(tried && reason.trim() === '') || undefined}
      />
      <SelectField
        label={t('exceptions.new.days')}
        value={String(days)}
        onChange={(event) => setDays(Number(event.target.value))}
        options={DAYS.filter((value) => !everyRule || value <= MAX_EVERY_RULE_DAYS).map(
          (value) => ({ value: String(value), label: t(`exceptions.days.${value}`) }),
        )}
      />
      <div className="flex flex-col gap-3">
        <Checkbox
          label={t('exceptions.new.everyRule')}
          checked={everyRule}
          onChange={(event) => {
            setEveryRule(event.target.checked);
            if (event.target.checked) setDays(Math.min(days, MAX_EVERY_RULE_DAYS));
          }}
        />
        {open > 0 ? (
          <Checkbox
            label={
              known?.own && others === 0
                ? t('exceptions.new.closeOwn')
                : t(known?.own ? 'exceptions.new.closeOwnAnd' : 'exceptions.new.closeOpen', {
                    count: others,
                    value: format.number(others),
                  })
            }
            checked={closeOpen}
            onChange={(event) => setCloseOpen(event.target.checked)}
          />
        ) : null}
        {open > 0 && closeOpen ? (
          <SelectField
            label={t('exceptions.new.closeAs')}
            value={closeAs}
            onChange={(event) =>
              setCloseAs(CLOSE_AS.find((value) => value === event.target.value) ?? 'benign')
            }
            options={CLOSE_AS.map((value) => ({
              value,
              label: t(`resolutionsExplained.${value}`),
            }))}
          />
        ) : null}
      </div>

      {tried && (body === null || reason.trim() === '') ? (
        <p role="alert" className="font-semibold text-danger">
          {t(body === null ? 'exceptions.new.missingWhat' : 'exceptions.new.missingReason')}
        </p>
      ) : null}
      {create.error ? <ErrorState error={create.error} /> : null}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Button onClick={onClose}>{t('exceptions.new.cancel')}</Button>
          <Button type="submit" variant="primary" loading={flight.busy}>
            {t('exceptions.new.submit')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}

/** Something the event says: ticked, it is asked for, and how can be changed. */
function ChoiceRow({
  choice,
  draft,
  full,
  onChange,
}: {
  choice: Choice;
  draft: Draft | undefined;
  /** There is no room for another one. */
  full: boolean;
  onChange: (draft: Draft | null) => void;
}) {
  const { t } = useTranslation();
  const name = choice.known ? t(`exceptions.known.${choice.known}`) : choice.field;
  return (
    <li className={clsx('flex flex-col gap-2 px-3 py-2.5', draft && 'bg-selected')}>
      <label className="grid cursor-pointer grid-cols-[18px_minmax(0,1fr)] gap-x-2.5">
        <Checkbox
          className="mt-0.5"
          checked={draft !== undefined}
          disabled={full && draft === undefined}
          onChange={(event) => onChange(event.target.checked ? draftOf(choice) : null)}
        />
        <span className="flex min-w-0 flex-col">
          <span className="flex flex-wrap items-baseline gap-x-2">
            <span
              className={clsx('font-semibold text-fg', !choice.known && 'font-mono text-small')}
            >
              {name}
            </span>{' '}
            {choice.known ? (
              <span className="font-mono text-caption text-muted">{choice.field}</span>
            ) : null}
          </span>{' '}
          {draft ? null : (
            <span className="line-clamp-2 font-mono text-small break-all text-muted">
              {choice.value}
            </span>
          )}
        </span>
      </label>
      {draft ? (
        <Compared
          name={name}
          draft={draft}
          long={choice.value.length > SHORT_VALUE}
          onChange={onChange}
        />
      ) : null}
    </li>
  );
}

/** What fits in the field beside the comparison. */
const SHORT_VALUE = 24;
/** Characters of a line of the field under it, and the most lines that it takes. */
const LINE = 34;
const MAX_LINES = 6;

/** How the value is compared, and with what. */
function Compared({
  name,
  draft,
  long = false,
  onChange,
}: {
  name: string;
  draft: Draft;
  /** A command or a path, which has to be read whole. */
  long?: boolean;
  onChange: (draft: Draft) => void;
}) {
  const { t } = useTranslation();
  const kinds = [...new Set([...kindsFor(draft.value), draft.kind])];
  const value = {
    label: t('exceptions.new.valueOf', { name }),
    hideLabel: true,
    mono: true,
    value: draft.value,
    maxLength: MAX_EXCEPTION_VALUE_LENGTH,
    spellCheck: false,
    autoCapitalize: 'none',
    autoComplete: 'off',
    'aria-invalid':
      (draft.value !== '' && exceptionValueProblem(draft.kind, draft.value) !== undefined) ||
      undefined,
    onChange: (event: ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
      onChange({ ...draft, value: event.target.value }),
  };
  return (
    <div
      className={clsx(
        'grid grid-cols-1 gap-2 pl-7',
        !long && 'sm:grid-cols-[9.5rem_minmax(0,1fr)]',
      )}
    >
      <SelectField
        hideLabel
        label={t('exceptions.new.kindOf', { name })}
        value={draft.kind}
        onChange={(event) => onChange({ ...draft, kind: event.target.value as ExceptionKind })}
        options={kinds.map((kind) => ({ value: kind, label: t(`alertDetail.why.kinds.${kind}`) }))}
      />
      {long ? (
        <TextArea
          {...value}
          rows={Math.min(MAX_LINES, Math.max(2, Math.ceil(draft.value.length / LINE)))}
        />
      ) : (
        <TextField {...value} />
      )}
    </div>
  );
}

/** A field that the example does not have. */
function HandRow({ draft, onChange }: { draft: Draft; onChange: (draft: Draft | null) => void }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-2 rounded-control border border-line bg-selected px-3 py-2.5">
      <div className="flex items-end gap-2">
        <TextField
          className="flex-1"
          label={t('exceptions.new.field')}
          hint={t('exceptions.new.fieldHint')}
          value={draft.field}
          maxLength={200}
          spellCheck={false}
          autoCapitalize="none"
          autoComplete="off"
          mono
          onChange={(event) => onChange({ ...draft, field: event.target.value })}
        />
      </div>
      <Compared name={t('exceptions.new.thisField')} draft={draft} onChange={onChange} />
      <Button variant="quiet" size="sm" className="w-fit" onClick={() => onChange(null)}>
        {t('exceptions.new.remove')}
      </Button>
    </div>
  );
}

/** What it would have done with the alerts of the last days. */
function Reach({
  chosen,
  whole,
  reach,
  failed,
  everyRule,
  weak,
}: {
  chosen: boolean;
  whole: boolean;
  reach: ExceptionReach | undefined;
  failed: boolean;
  everyRule: boolean;
  /** Only things that an attacker can write as they please. */
  weak: boolean;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const titleId = useId();
  const amounts = reach && {
    days: EXCEPTION_REACH_DAYS,
    count: reach.looked,
    looked: format.number(reach.looked),
    covered: format.number(reach.covered),
  };
  const partly = reach?.partly.alerts
    ? {
        count: reach.partly.alerts,
        value: format.number(reach.partly.alerts),
        events: format.number(reach.partly.events),
        kept: format.number(reach.partly.kept),
      }
    : undefined;
  let text: ReactNode;
  let warn = false;
  if (!chosen) text = t('exceptions.reach.nothing');
  else if (!whole) text = t('exceptions.reach.unfinished');
  else if (failed) text = t('exceptions.reach.failed');
  else if (!reach || !amounts) {
    text = (
      <span className="inline-flex items-center gap-2">
        <LoaderCircle aria-hidden="true" className="size-3.5 animate-spin" />
        {t('exceptions.reach.asking')}
      </span>
    );
  } else if (reach.looked === 0) text = t('exceptions.reach.noAlerts', amounts);
  else if (reach.covered === 0 && partly) text = t('exceptions.reach.partly', partly);
  else if (reach.covered === 0) {
    warn = true;
    text = t('exceptions.reach.none', amounts);
  } else {
    const some = t(everyRule ? 'exceptions.reach.someOfAll' : 'exceptions.reach.some', amounts);
    text = partly ? `${some} ${t('exceptions.reach.partlyToo', partly)}` : some;
  }
  const all =
    reach !== undefined && reach.looked > 1 && reach.covered + reach.partly.alerts === reach.looked;
  return (
    <section
      aria-labelledby={titleId}
      className="flex flex-col gap-1.5 rounded-control border border-line bg-hover px-3 py-2.5"
    >
      <h3 id={titleId} className="text-small font-semibold text-fg">
        {t('exceptions.reach.title')}
      </h3>
      <p role="status" className="flex items-start gap-2 text-fg">
        {warn ? (
          <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn" />
        ) : null}
        <span>{text}</span>
      </p>
      {reach?.own === false && reach.covered > 0 ? (
        <p className="flex items-start gap-2 text-fg">
          <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn" />
          {t('exceptions.reach.notOwn')}
        </p>
      ) : null}
      {all && !everyRule ? (
        <p className="text-small text-muted">{t('exceptions.reach.all')}</p>
      ) : null}
      {weak ? (
        <p className="flex items-start gap-2 text-small text-fg">
          <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn" />
          {t('exceptions.reach.weak')}
        </p>
      ) : null}
    </section>
  );
}
