/**
 * Where a rule is written (S30): a new one, a copy of another, one that begins with an event, or
 * another text for one that was written here. The server says what is wrong with it while it is
 * written, and it can be tried before it is saved.
 */
import {
  MAX_RULE_LENGTH,
  ruleDraftQuerySchema,
  type RuleCheck,
  type RuleProblem,
} from '@centinela/shared';
import { CircleAlert, CircleCheck, LoaderCircle, Save } from 'lucide-react';
import { useId, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate, useParams, useSearchParams } from 'react-router';
import { z } from 'zod';
import { ApiError } from '../../../api/client';
import { useRule } from '../../../api/hooks';
import { Button, ButtonLink } from '../../../components/ui/Button';
import { PageHeader } from '../../../components/ui/PageHeader';
import { Panel } from '../../../components/ui/Panel';
import { EmptyState, ErrorState, LoadingState } from '../../../components/ui/States';
import { useToasts } from '../../../components/ui/toast-context';
import { isLanguage } from '../../../i18n';
import { useDocumentTitle } from '../../../lib/document-title';
import { useFormat } from '../../../lib/format';
import { useSingleFlight } from '../../../lib/single-flight';
import { randomUuid } from '../../../lib/uuid';
import { RuleBreadcrumb } from '../RuleBreadcrumb';
import { FieldsOfItsLogs, Versions, WhatItWillDo } from './EditorAside';
import { useDraft, useRuleCheck, useSaveRule, type DraftFrom } from './hooks';
import { forgetText, keepText, readKeptText } from './kept-text';
import { NotDone } from './NotDone';
import { ProblemList } from './ProblemList';
import { RuleText, type RuleTextHandle } from './RuleText';
import { TryRule } from './TryRule';

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

const pathOf = (id: string) => `/rules/${encodeURIComponent(id)}`;

/** What the address says that it begins with; with neither of them, or both, an example. */
function beginsWith(params: URLSearchParams): DraftFrom {
  const asked = ruleDraftQuerySchema.safeParse({
    from: params.get('from') ?? undefined,
    event: params.get('event') ?? undefined,
  });
  if (!asked.success) return {};
  const { from, event } = asked.data;
  return { ...(from === undefined ? {} : { from }), ...(event === undefined ? {} : { event }) };
}

/** `/rules/new`, with what it begins with in the address. */
export function NewRulePage() {
  const { t, i18n } = useTranslation();
  const [params] = useSearchParams();
  useDocumentTitle(t('ruleEditor.newTitle'));
  const from = beginsWith(params);
  const language = isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
  const draft = useDraft(from, language);
  const of = `new:${from.from ?? from.event ?? ''}`;
  return (
    <section>
      {draft.data === undefined ? (
        <>
          <PageHeader
            eyebrow={<RuleBreadcrumb current={t('ruleEditor.newTitle')} />}
            title={t('ruleEditor.newTitle')}
            description={t('ruleEditor.description')}
          />
          {draft.isError ? (
            <ErrorState error={draft.error} onRetry={() => draft.refetch()} />
          ) : (
            <LoadingState label={t('ruleEditor.loading')} />
          )}
        </>
      ) : (
        <Editor key={of} of={of} initial={draft.data.source} event={from.event} saved={null} />
      )}
    </section>
  );
}

/** `/rules/:id/edit`, for the rules that were written here. */
export function EditRulePage() {
  const { t } = useTranslation();
  const id = z.guid().safeParse(useParams().id);
  useDocumentTitle(t('ruleEditor.editTitle'));
  if (!id.success) return <NotFound />;
  return <EditRule key={id.data} id={id.data} />;
}

function NotFound() {
  const { t } = useTranslation();
  return (
    <section>
      <RuleBreadcrumb />
      <EmptyState title={t('ruleDetail.notFound')} />
    </section>
  );
}

function EditRule({ id }: { id: string }) {
  const { t } = useTranslation();
  const detail = useRule(id);
  if (detail.data === undefined) {
    if (detail.error instanceof ApiError && detail.error.status === 404) return <NotFound />;
    return (
      <section>
        <RuleBreadcrumb />
        {detail.isError ? (
          <ErrorState error={detail.error} onRetry={() => detail.refetch()} />
        ) : (
          <LoadingState />
        )}
      </section>
    );
  }
  const { rule, source, own } = detail.data;
  if (own === null) {
    return (
      <section>
        <PageHeader
          eyebrow={<RuleBreadcrumb rule={{ to: pathOf(id), title: rule.title }} />}
          title={t('ruleEditor.editTitle')}
        />
        <EmptyState
          title={t('ruleEditor.notOwn')}
          description={t('ruleEditor.notOwnHint')}
          action={
            <ButtonLink to={`/rules/new?from=${encodeURIComponent(id)}`}>
              {t('ruleDetail.copy')}
            </ButtonLink>
          }
        />
      </section>
    );
  }
  return (
    <section>
      <Editor
        of={id}
        initial={source}
        event={undefined}
        saved={{ id, title: rule.title, source, ...own }}
      />
    </section>
  );
}

const isUntitled = ({ code, detail }: RuleProblem) => code === 'missing' && detail === 'title';

/** What is saved of the rule now, which can change while somebody writes. */
interface Saved {
  id: string;
  title: string;
  source: string;
  version: number;
  changedBy: string;
  changedAt: string;
}

function Editor({
  of,
  initial,
  event,
  saved,
}: {
  /** What the text is kept under in this tab. */
  of: string;
  initial: string;
  event: string | undefined;
  saved: Saved | null;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const navigate = useNavigate();
  const { push } = useToasts();
  const statusId = useId();
  const field = useRef<RuleTextHandle>(null);
  const flight = useSingleFlight();
  const [kept] = useState(() => readKeptText(of));
  const [text, setText] = useState(kept?.text ?? initial);
  /** The version that the text was begun from: what is saved later is somebody else's. */
  const [begun, setBegun] = useState(kept?.version ?? saved?.version ?? null);
  const [note, setNote] = useState<'kept' | number | null>(
    kept !== null && kept.text !== initial ? 'kept' : null,
  );
  const tooLong = text.length > MAX_RULE_LENGTH;
  const check = useRuleCheck(text, saved?.id, !tooLong);
  const save = useSaveRule(saved?.id);

  const problems = check.data?.problems ?? [];
  const errors = problems.filter(({ severity }) => severity === 'error');
  const empty = text.trim() === '';
  const fine = check.current && errors.length === 0 && !empty && !tooLong;
  // It has to have a title to be saved, and not to look for something.
  const triable = check.current && errors.every(isUntitled) && !empty && !tooLong;
  const marks = new Map<number, 'error' | 'warning'>();
  for (const { line, severity } of problems) {
    if (line !== null && marks.get(line) !== 'error') marks.set(line, severity);
  }
  // While this one is being saved, the version that is read again is the one of this text.
  const mine = save.isPending || save.isSuccess;
  const meanwhile =
    !mine && saved !== null && begun !== null && saved.version !== begun ? saved : null;

  function write(next: string) {
    setText(next);
    if (next === initial) forgetText(of);
    else if (next.length <= MAX_RULE_LENGTH) keepText(of, { text: next, version: begun });
  }

  function startOver() {
    field.current?.replaceAll(initial);
    forgetText(of);
    setBegun(saved?.version ?? null);
    setNote(null);
  }

  function giveId({ line }: RuleProblem) {
    const id = `id: ${randomUuid()}`;
    if (line !== null) {
      field.current?.writeLine(line, id, 'over');
      return;
    }
    const title = text.split('\n').findIndex((one) => one.startsWith('title:'));
    field.current?.writeLine(Math.max(0, title) + 1, id, 'after');
  }

  function submit() {
    flight.run(() =>
      save.mutateAsync(
        { source: text, version: saved?.version ?? null },
        {
          onSuccess: (rule) => {
            forgetText(of);
            push({
              title: t(saved === null ? 'ruleEditor.created' : 'ruleEditor.changed'),
              description: t(rule.enabled ? 'ruleEditor.changedNow' : 'ruleEditor.isOff'),
            });
            void navigate(pathOf(rule.id));
          },
        },
      ),
    );
  }

  return (
    <>
      <PageHeader
        eyebrow={
          <RuleBreadcrumb
            {...(saved === null ? {} : { rule: { to: pathOf(saved.id), title: saved.title } })}
            current={t(saved === null ? 'ruleEditor.newTitle' : 'ruleEditor.editTitle')}
          />
        }
        title={t(saved === null ? 'ruleEditor.newTitle' : 'ruleEditor.editTitle')}
        description={t('ruleEditor.description')}
        actions={
          <>
            <ButtonLink to={saved === null ? '/rules' : pathOf(saved.id)}>
              {t('ruleEditor.cancel')}
            </ButtonLink>
            <Button
              variant="primary"
              icon={Save}
              loading={flight.busy}
              disabled={!fine}
              aria-describedby={statusId}
              onClick={submit}
            >
              {t('ruleEditor.save')}
            </Button>
          </>
        }
      />
      <div className="flex flex-col gap-4">
        {save.isError ? (
          <NotDone
            title={t('ruleEditor.saveFailed')}
            error={save.error}
            gone={t('ruleEditor.refused.gone')}
          />
        ) : null}
        {meanwhile === null ? null : (
          <Notice>
            {t('ruleEditor.conflict', {
              who: meanwhile.changedBy,
              when: format.relative(meanwhile.changedAt),
            })}
          </Notice>
        )}
        {note === null ? null : (
          <Notice>
            {note === 'kept'
              ? t('ruleEditor.kept')
              : t('ruleEditor.versions.used', { version: note })}{' '}
            <button type="button" onClick={startOver} className={`whitespace-nowrap ${LINK}`}>
              {t('ruleEditor.startOver')}
            </button>
          </Notice>
        )}
        <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
          <div className="flex min-w-0 flex-col gap-4">
            <Panel
              title={t('ruleEditor.text')}
              aside={
                <Status
                  id={statusId}
                  check={check.current ? check.data : undefined}
                  failed={check.isError}
                  empty={empty}
                  tooLong={tooLong}
                />
              }
            >
              <div className="flex flex-col gap-4">
                <RuleText
                  ref={field}
                  value={text}
                  onChange={write}
                  marks={marks}
                  describedBy={statusId}
                />
                {empty || tooLong ? null : (
                  <ProblemList
                    problems={problems}
                    onGo={(line) => field.current?.goTo(line)}
                    onChange={(line, words, others) => field.current?.replaceIn(line, words, others)}
                    onNewId={giveId}
                  />
                )}
              </div>
            </Panel>
            <TryRule source={text} id={saved?.id} event={event} ready={triable} />
          </div>
          <div className="flex min-w-0 flex-col gap-4">
            <WhatItWillDo check={empty ? undefined : check.data} isNew={saved === null} />
            <FieldsOfItsLogs
              fields={check.data?.fields ?? []}
              onInsert={(name) => field.current?.insert(name)}
            />
            {saved === null ? null : (
              <Versions
                rule={saved}
                current={saved.version}
                onUse={({ version, source }) => {
                  field.current?.replaceAll(source);
                  setNote(version);
                }}
              />
            )}
          </div>
        </div>
      </div>
    </>
  );
}

function Notice({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="flex items-start gap-2 text-fg">
      <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn" />
      <span>{children}</span>
    </p>
  );
}

/** How the text is, in a few words: they are read out when they change. */
function Status({
  id,
  check,
  failed,
  empty,
  tooLong,
}: {
  id: string;
  /** Of what is written now; undefined while it is not known. */
  check: RuleCheck | undefined;
  failed: boolean;
  empty: boolean;
  tooLong: boolean;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const all = check?.problems ?? [];
  const errors = all.filter(({ severity }) => severity === 'error').length;
  const warnings = all.length - errors;
  const looked =
    warnings === 0 ? '' : `, ${t('ruleEditor.toLook', { count: warnings })}`;
  const [icon, text] = empty
    ? [null, t('ruleEditor.empty')]
    : tooLong
      ? [<Wrong key="i" />, t('ruleEditor.tooLong', { value: format.number(MAX_RULE_LENGTH) })]
      : failed
        ? [<Wrong key="i" />, t('ruleEditor.checkFailed')]
        : check === undefined
          ? [
              <LoaderCircle key="i" aria-hidden="true" className="size-4 animate-spin" />,
              t('ruleEditor.checking'),
            ]
          : errors > 0
            ? [<Wrong key="i" />, `${t('ruleEditor.toFix', { count: errors })}${looked}`]
            : [
                <CircleCheck
                  key="i"
                  aria-hidden="true"
                  strokeWidth={2}
                  className="size-4 text-ok"
                />,
                `${t('ruleEditor.fine')}${looked}`,
              ];
  return (
    <span id={id} role="status" className="flex items-center gap-1.5 text-fg">
      {icon}
      {text}
    </span>
  );
}

function Wrong() {
  return <CircleAlert aria-hidden="true" strokeWidth={2} className="size-4 text-danger" />;
}
