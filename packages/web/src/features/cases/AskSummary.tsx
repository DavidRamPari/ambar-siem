/**
 * Asking an AI for the summary of a case (S37). The drawer has all that is going to be sent, and
 * only that is sent: the server is told which text it was by its SHA-256. What comes back is one
 * more entry of the timeline, which says that an AI wrote it.
 */
import type { CaseDetail, PlaybookLanguage, SummaryWriter } from '@centinela/shared';
import { Sparkles } from 'lucide-react';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { Checkbox } from '../../components/ui/Fields';
import { LoadingRegion, SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { FormError } from '../auth/FormError';
import { useAskSummary, useSummaryDraft } from './hooks';
import { caseProblem, summaryProblem } from './problem';

/** The button, where the server has an AI to ask. */
export function AskSummary({ detail }: { detail: CaseDetail }) {
  const { t } = useTranslation();
  const [asking, setAsking] = useState(false);
  const { writer, case: found } = detail;
  if (writer === null) return null;
  return (
    <>
      <Button icon={Sparkles} variant="quiet" className="w-fit" onClick={() => setAsking(true)}>
        {t('cases.summary.ask')}
      </Button>
      {asking ? (
        <AskSummaryDrawer
          id={found.id}
          number={found.number}
          writer={writer}
          onClose={() => setAsking(false)}
        />
      ) : null}
    </>
  );
}

function AskSummaryDrawer({
  id,
  number,
  writer,
  onClose,
}: {
  id: string;
  number: number;
  writer: SummaryWriter;
  onClose: () => void;
}) {
  const { t, i18n } = useTranslation();
  const format = useFormat();
  const { push } = useToasts();
  const lang: PlaybookLanguage = i18n.resolvedLanguage === 'es' ? 'es' : 'en';
  const [written, setWritten] = useState(false);
  const draft = useSummaryDraft(id, { lang, written });
  const ask = useAskSummary(id);
  const flight = useSingleFlight();
  const hintId = useId();
  const { data } = draft;
  const changed = ask.error instanceof ApiError && ask.error.status === 409;

  function send() {
    if (data === undefined) return;
    flight.run(async () => {
      try {
        await ask.mutateAsync({ lang, written, sha256: data.sha256 });
        push({ title: t('cases.summary.done') });
        onClose();
      } catch (error) {
        // Another person did something in the case: this is what would be sent now.
        if (error instanceof ApiError && error.status === 409) await draft.refetch();
      }
    });
  }

  return (
    <Drawer
      eyebrow={`${t('cases.one')} ${number}`}
      title={t('cases.summary.title')}
      onClose={onClose}
    >
      <div className="flex flex-1 flex-col gap-5">
        <div className="flex flex-col gap-2">
          <p>{t('cases.summary.what')}</p>
          <p className="break-words text-muted">
            {t(writer.inside ? 'cases.summary.inside' : 'cases.summary.outside', {
              model: writer.model,
              host: writer.host,
            })}
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <Checkbox
            label={t('cases.summary.written')}
            aria-describedby={hintId}
            checked={written}
            disabled={flight.busy}
            onChange={(event) => setWritten(event.target.checked)}
          />
          <p id={hintId} className="pl-[26px] text-small text-muted">
            {t('cases.summary.writtenHint')}
          </p>
        </div>
        {data === undefined ? (
          draft.isError ? (
            <ErrorState error={draft.error} onRetry={() => draft.refetch()} />
          ) : (
            <LoadingRegion label={t('cases.summary.loading')}>
              <SkeletonLines lines={8} />
            </LoadingRegion>
          )
        ) : (
          <div className="flex min-w-0 flex-col gap-2">
            <h3 className="font-bold text-fg">{t('cases.summary.sent')}</h3>
            <p className="text-small text-muted">
              {t('cases.summary.labels', { count: data.labels })}
              {data.written.labels > 0
                ? ` ${t('cases.summary.inWritten', {
                    count: data.written.labels,
                    words: format.number(data.written.words),
                  })}`
                : null}
            </p>
            <CodeBlock text={data.facts} label={t('cases.summary.sent')} className="max-h-96" />
            <details className="text-small">
              <summary className="w-fit cursor-pointer font-semibold text-fg">
                {t('cases.summary.instructions')}
              </summary>
              <CodeBlock
                text={data.instructions}
                label={t('cases.summary.instructions')}
                className="mt-2 max-h-60"
              />
            </details>
          </div>
        )}
        {ask.isError && !flight.busy ? (
          <FormError>
            {changed ? caseProblem(t, ask.error) : summaryProblem(t, ask.error, writer.host)}
          </FormError>
        ) : null}
        <DrawerFooter>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Button onClick={onClose}>{t('cases.cancel')}</Button>
            <Button
              variant="primary"
              loading={flight.busy}
              disabled={data === undefined || draft.isPlaceholderData}
              onClick={send}
            >
              {flight.busy ? t('cases.summary.waiting') : t('cases.summary.send')}
            </Button>
          </div>
        </DrawerFooter>
      </div>
    </Drawer>
  );
}
