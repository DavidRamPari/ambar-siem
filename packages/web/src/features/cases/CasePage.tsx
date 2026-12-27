/**
 * One case (S33): what happened and what was done, in order, and beside it who has it, how
 * long it is taking, who it is about, and what else could be of it.
 */
import {
  MAX_CASE_TEXT_LENGTH,
  MAX_CASE_TITLE_LENGTH,
  isSharedAccount,
  type Alert,
  type Case,
  type CaseDetail,
  type EntityKind,
} from '@centinela/shared';
import {
  ChevronRight,
  FileText,
  FolderPlus,
  MessageSquarePlus,
  Pencil,
  Search,
} from 'lucide-react';
import { useRef, useState, type FormEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router';
import { z } from 'zod';
import { ApiError } from '../../api/client';
import { SeverityBadge } from '../../components/ui/Badges';
import { Button, ButtonLink } from '../../components/ui/Button';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { TextArea, TextField } from '../../components/ui/Fields';
import { None } from '../../components/ui/None';
import { PageHeader } from '../../components/ui/PageHeader';
import { Panel } from '../../components/ui/Panel';
import { LoadingRegion, SkeletonLines } from '../../components/ui/Skeleton';
import { EmptyState, ErrorState, RefreshFailed } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { useCan } from '../auth/hooks';
import { entityPath } from '../entities/links';
import { caseReportPath } from '../reports/links';
import { CaseRuns } from '../response/CaseRuns';
import { CaseTasks } from '../response/CaseTasks';
import { AlertPicker } from './AlertPicker';
import { AskSummary } from './AskSummary';
import { BringAlertsDrawer } from './BringAlertsDrawer';
import { CaseTimeline } from './CaseTimeline';
import { CaseWork } from './CaseWork';
import { useAddToCase, useCase, useCaseActions } from './hooks';
import { CaseStateBadge } from './parts';
import { caseProblem } from './problem';

const idSchema = z.uuid();
const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';
const COLUMNS = 'grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_360px]';

export default function CasePage() {
  const { t } = useTranslation();
  const id = idSchema.safeParse(useParams().id);
  return id.success ? (
    <CaseById key={id.data} id={id.data} />
  ) : (
    <EmptyState title={t('cases.notFound')} />
  );
}

function CaseById({ id }: { id: string }) {
  const { t } = useTranslation();
  const detail = useCase(id);
  const found = detail.data?.case;
  const gone = detail.error instanceof ApiError && detail.error.status === 404;
  useDocumentTitle(
    found
      ? t('cases.numbered', { number: found.number, title: found.title })
      : gone
        ? t('cases.notFound')
        : t('cases.one'),
  );
  if (detail.data === undefined) {
    if (gone) return <EmptyState title={t('cases.notFound')} />;
    return detail.isError ? (
      <ErrorState error={detail.error} onRetry={() => detail.refetch()} />
    ) : (
      <LoadingRegion label={t('cases.loadingOne')}>
        <div className={COLUMNS}>
          <Panel title={t('cases.timeline.title')}>
            <SkeletonLines lines={8} />
          </Panel>
          <Panel title={t('cases.work.title')}>
            <SkeletonLines lines={4} />
          </Panel>
        </div>
      </LoadingRegion>
    );
  }
  return (
    <section>
      <Head found={detail.data.case} />
      {detail.isRefetchError ? (
        <RefreshFailed error={detail.error} onRetry={() => detail.refetch()} />
      ) : null}
      <Body detail={detail.data} />
    </section>
  );
}

function Head({ found }: { found: Case }) {
  const { t } = useTranslation();
  const format = useFormat();
  const can = useCan('analyst');
  const [renaming, setRenaming] = useState(false);
  return (
    <>
      <PageHeader
        eyebrow={
          <nav aria-label={t('common.breadcrumb')} className="text-small text-muted">
            <ol className="flex items-center gap-1.5">
              <li>
                <Link to="/cases" className={LINK}>
                  {t('cases.title')}
                </Link>
              </li>
              <li className="flex items-center gap-1.5">
                <ChevronRight aria-hidden="true" strokeWidth={2} className="size-3.5" />
                <span aria-current="page" className="font-mono">
                  {found.number}
                </span>
              </li>
            </ol>
          </nav>
        }
        title={<span className="break-words">{found.title}</span>}
        description={
          <span className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1.5">
            {found.level === null ? null : <SeverityBadge level={found.level} />}
            <CaseStateBadge state={found.state} />
            <span>
              {t('cases.alerts', { count: found.alerts, value: format.number(found.alerts) })}
            </span>
            <span>
              {t('cases.openedBy', {
                by: found.openedBy,
                date: format.shortDateTime(found.openedAt),
              })}
            </span>
          </span>
        }
        actions={
          <>
            {can && found.state === 'open' && !renaming ? (
              <Button icon={Pencil} onClick={() => setRenaming(true)}>
                {t('cases.rename.title')}
              </Button>
            ) : null}
            <ButtonLink to={caseReportPath(found.id)} icon={FileText}>
              {t('reports.case.link')}
            </ButtonLink>
          </>
        }
      />
      {renaming ? <Rename found={found} onDone={() => setRenaming(false)} /> : null}
    </>
  );
}

function Rename({ found, onDone }: { found: Case; onDone: () => void }) {
  const { t } = useTranslation();
  const { update } = useCaseActions(found.id);
  const flight = useSingleFlight();
  const [title, setTitle] = useState(found.title);
  function submit(event: FormEvent) {
    event.preventDefault();
    if (title.trim() === '') return;
    flight.run(() => update.mutateAsync({ title }, { onSuccess: onDone }));
  }
  return (
    <form onSubmit={submit} className="mb-4 flex max-w-2xl flex-col gap-2" noValidate>
      <div className="flex flex-wrap items-end gap-2">
        <span className="min-w-0 flex-1 basis-72">
          <TextField
            label={t('cases.open.name')}
            value={title}
            onChange={(event) => setTitle(event.target.value)}
            maxLength={MAX_CASE_TITLE_LENGTH}
            autoFocus
            required
          />
        </span>
        <Button
          type="submit"
          variant="primary"
          loading={flight.busy}
          disabled={title.trim() === ''}
        >
          {t('cases.rename.save')}
        </Button>
        <Button variant="quiet" onClick={onDone}>
          {t('cases.cancel')}
        </Button>
      </div>
      {update.isError ? <FormError>{caseProblem(t, update.error)}</FormError> : null}
    </form>
  );
}

function Body({ detail }: { detail: CaseDetail }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const can = useCan('analyst');
  const { case: found, alerts, entries, near, runs } = detail;
  const { remove } = useCaseActions(found.id);
  const flight = useSingleFlight();
  const working = can && found.state === 'open';
  const openTasks = detail.tasks.filter(({ state }) => state === 'open').length;
  const takeOut = (alert: Alert) =>
    flight.run(() =>
      remove.mutateAsync([alert.id], {
        onSuccess: () => push({ title: t('cases.timeline.removed') }),
        onError: (error) =>
          push({ tone: 'error', title: t('cases.failed'), description: caseProblem(t, error) }),
      }),
    );
  const more = working ? <MoreAlerts found={found} near={near} /> : null;
  return (
    <div className={COLUMNS}>
      <div className="flex min-w-0 flex-col gap-4">
        {/* In a case without alerts this is what there is to do first. */}
        {alerts.length === 0 ? more : null}
        <CaseRuns found={found} runs={runs} />
        <CaseTasks detail={detail} />
        <Panel title={t('cases.timeline.title')}>
          <CaseTimeline
            alerts={alerts}
            entries={entries}
            usual={found.state === 'open' ? 'acknowledged' : 'closed'}
            onRemove={working ? takeOut : undefined}
          />
          {can ? <CommentForm detail={detail} /> : null}
        </Panel>
      </div>
      <div className="flex min-w-0 flex-col gap-4">
        <CaseWork
          found={found}
          alerts={alerts}
          lastEntry={entries.at(-1)?.id}
          openTasks={openTasks}
        />
        {alerts.length > 0 ? more : null}
        <Took found={found} />
        {alerts.length > 0 ? <About alerts={alerts} /> : null}
      </div>
    </div>
  );
}

function CommentForm({ detail }: { detail: CaseDetail }) {
  const { t } = useTranslation();
  const { comment } = useCaseActions(detail.case.id);
  const flight = useSingleFlight();
  const [text, setText] = useState('');
  const [added, setAdded] = useState(false);
  const field = useRef<HTMLTextAreaElement>(null);
  function submit(event: FormEvent) {
    event.preventDefault();
    if (text.trim() === '') return;
    setAdded(false);
    flight.run(async () => {
      await comment.mutateAsync(text.trim());
      setText('');
      setAdded(true);
      field.current?.focus();
    });
  }
  return (
    <form
      onSubmit={submit}
      className="mt-4 flex flex-col gap-3 border-t border-line pt-4"
      noValidate
    >
      <TextArea
        ref={field}
        label={t('cases.comment.label')}
        hint={t('cases.comment.hint')}
        rows={3}
        maxLength={MAX_CASE_TEXT_LENGTH}
        value={text}
        readOnly={flight.busy}
        onChange={(event) => setText(event.target.value)}
      />
      {comment.isError ? <FormError>{caseProblem(t, comment.error)}</FormError> : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="submit"
          icon={MessageSquarePlus}
          loading={flight.busy}
          disabled={text.trim() === ''}
        >
          {t('cases.comment.submit')}
        </Button>
        <AskSummary detail={detail} />
      </div>
      {/* It is in the list above, which whoever hears the page does not know. */}
      <p role="status" className="sr-only">
        {added ? t('cases.comment.added') : null}
      </p>
    </form>
  );
}

/** What else could go with it (S54): what is near, and a way to look for any other alert. */
function MoreAlerts({ found, near }: { found: Case; near: readonly Alert[] }) {
  const { t } = useTranslation();
  const [looking, setLooking] = useState(false);
  const look = (
    <Button icon={Search} className="w-fit" onClick={() => setLooking(true)}>
      {t(near.length > 0 ? 'cases.bring.others' : 'cases.bring.look')}
    </Button>
  );
  return (
    <>
      {near.length > 0 ? (
        <Near id={found.id} near={near} look={look} />
      ) : (
        <Panel title={t(found.alerts === 0 ? 'cases.bring.empty' : 'cases.bring.more')}>
          <p className="mb-3 text-muted">
            {t(found.alerts === 0 ? 'cases.bring.emptyHint' : 'cases.bring.moreHint')}
          </p>
          {look}
        </Panel>
      )}
      {looking ? <BringAlertsDrawer id={found.id} onClose={() => setLooking(false)} /> : null}
    </>
  );
}

/** Open alerts of no case about the same hosts, users or addresses. */
function Near({ id, near, look }: { id: string; near: readonly Alert[]; look: ReactNode }) {
  const { t } = useTranslation();
  const add = useAddToCase();
  const flight = useSingleFlight();
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  // Another person may have put some of them in a case meanwhile.
  const ids = near.map((alert) => alert.id).filter((alertId) => chosen.has(alertId));
  return (
    <Panel title={t('cases.near.title')}>
      <p className="mb-3 text-muted">{t('cases.near.hint')}</p>
      <AlertPicker
        alerts={near}
        chosen={chosen}
        onChange={setChosen}
        label={t('cases.near.title')}
      />
      {add.isError ? <FormError>{caseProblem(t, add.error)}</FormError> : null}
      <div className="mt-3 flex flex-wrap gap-2">
        <Button
          icon={FolderPlus}
          className="w-fit"
          loading={flight.busy}
          disabled={ids.length === 0}
          onClick={() =>
            flight.run(() =>
              add.mutateAsync({ id, alertIds: ids }, { onSuccess: () => setChosen(new Set()) }),
            )
          }
        >
          {ids.length === 0 ? t('cases.near.add') : t('cases.near.addSome', { count: ids.length })}
        </Button>
        {look}
      </div>
    </Panel>
  );
}

/** From the first alert until somebody opened the case, and until it was closed. */
function Took({ found }: { found: Case }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { firstAlertAt, openedAt, closedAt } = found;
  const since = Math.min(Date.parse(firstAlertAt ?? openedAt), Date.parse(openedAt));
  const span = (iso: string) => format.span(Date.parse(iso) - since);
  return (
    <Panel title={t('cases.took.title')}>
      <DescriptionList
        items={[
          {
            term: t('cases.took.first'),
            value:
              firstAlertAt === null ? (
                <None feminine />
              ) : (
                <time dateTime={firstAlertAt}>{format.shortDateTime(firstAlertAt)}</time>
              ),
          },
          {
            term: t('cases.took.opened'),
            value:
              Date.parse(openedAt) - since < 1000
                ? t('cases.took.atOnce')
                : t('cases.took.after', { span: span(openedAt) }),
          },
          {
            term: t('cases.took.closed'),
            value:
              closedAt === null
                ? t('cases.took.not')
                : t('cases.took.after', { span: span(closedAt) }),
          },
        ]}
      />
    </Panel>
  );
}

/** How many of each kind are named. */
const NAMES = 6;

/** The hosts, users and addresses of its alerts, those of most alerts first. */
function About({ alerts }: { alerts: readonly Alert[] }) {
  const { t } = useTranslation();
  const named = (kind: EntityKind, names: string[]) => {
    const counts = new Map<string, number>();
    for (const name of names) counts.set(name, (counts.get(name) ?? 0) + 1);
    const sorted = [...counts.keys()].toSorted(
      (a, b) => (counts.get(b) ?? 0) - (counts.get(a) ?? 0),
    );
    if (sorted.length === 0) return [];
    return {
      term: t(`entities.kinds.${kind}`),
      value: (
        <span className="flex flex-col gap-1">
          {sorted.slice(0, NAMES).map((name) => (
            <Link
              key={name}
              to={entityPath(kind, name)}
              className={`w-fit font-mono [overflow-wrap:anywhere] ${LINK}`}
            >
              {name}
            </Link>
          ))}
          {sorted.length > NAMES ? (
            <span className="text-small text-muted">
              {t('cases.more', { count: sorted.length - NAMES })}
            </span>
          ) : null}
        </span>
      ),
    };
  };
  const items = [
    named(
      'host',
      alerts.flatMap(({ host, entities }) => [...new Set([host ?? [], entities.hosts].flat())]),
    ),
    named(
      'user',
      alerts.flatMap(({ entities }) => entities.users).filter((name) => !isSharedAccount(name)),
    ),
    named(
      'address',
      alerts.flatMap(({ entities }) => entities.ips),
    ),
  ].flat();
  if (items.length === 0) return null;
  return (
    <Panel title={t('cases.about')}>
      <DescriptionList items={items} />
    </Panel>
  );
}
