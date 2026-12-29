/** What came out of the files that were uploaded last, and the way to it (S72). */
import type { UploadSummary } from '@centinela/shared';
import { Bell, Search } from 'lucide-react';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { ButtonLink } from '../../components/ui/Button';
import { IS_DEMO } from '../../demo/is-demo';
import { useFormat } from '../../lib/format';
import { useRefusal } from '../../lib/refusal';
import { NOTHING_SENT, addUp } from './send';
import type { Upload } from './uploads';
import { useUploads } from './uploads-context';

export function ResultPanel() {
  const { files, phase } = useUploads();
  const sent = files.filter((upload) => upload.sent.pieces > 0);
  return phase === 'idle' && sent.length > 0 ? <Result sent={sent} /> : null;
}

function Result({ sent }: { sent: readonly Upload[] }) {
  const { t } = useTranslation();
  const format = useFormat();
  const headingId = useId();
  const total = sent.reduce<UploadSummary>(
    (sum, upload) => addUp(sum, upload.sent.summary),
    NOTHING_SENT,
  );
  return (
    <section
      role="status"
      aria-labelledby={headingId}
      className="flex min-w-0 flex-col gap-3 rounded-panel border border-line bg-raised px-4 py-4"
    >
      <h2 id={headingId} className="text-lead font-bold text-fg">
        {sent.some(({ state }) => state.kind === 'halfway')
          ? t('ingest.result.soFar')
          : t('ingest.result.title', { count: sent.length })}
      </h2>
      <ul className="flex flex-wrap gap-x-8 gap-y-1">
        <li>{t('ingest.result.accepted', { value: format.number(total.accepted) })}</li>
        {total.repeated > 0 ? (
          <li>{t('ingest.result.repeated', { value: format.number(total.repeated) })}</li>
        ) : null}
        <li>{t('ingest.result.rejected', { value: format.number(total.rejected) })}</li>
        <li>{t('ingest.result.alerts', { value: format.number(total.alertsCreated) })}</li>
      </ul>
      {IS_DEMO ? (
        <p className="max-w-prose">{t('ingest.result.demo')}</p>
      ) : total.period ? (
        <WhereItIs sent={sent} total={total} period={total.period} />
      ) : null}
      {sent
        .filter((upload) => upload.sent.summary.rejections.length > 0)
        .map((upload) => (
          <Refused key={upload.id} upload={upload} />
        ))}
    </section>
  );
}

/** Without a new alert, what the rules did with the lines. */
function whyNoAlerts({ accepted, repeated, alertsUpdated }: UploadSummary) {
  // One that was open grows once for each piece that has something of it: that is no number.
  if (alertsUpdated > 0) return 'oldAlerts';
  if (repeated === 0) return 'noAlerts';
  return accepted > 0 ? 'noAlertsOfNew' : 'nothingNew';
}

function WhereItIs({
  sent,
  total,
  period,
}: {
  sent: readonly Upload[];
  total: UploadSummary;
  period: NonNullable<UploadSummary['period']>;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const sources = new Set(sent.map(({ source }) => source ?? ''));
  const events = new URLSearchParams({ ...period });
  // Of one kind of log, only its events: the machines that send write in those days too.
  if (sources.size === 1) events.set('source', [...sources].join());
  return (
    <>
      <p className="max-w-prose">
        {t('ingest.result.period', {
          from: format.dateTime(period.from),
          to: format.dateTime(period.to),
        })}{' '}
        {total.alertsCreated > 0 ? null : t(`ingest.result.${whyNoAlerts(total)}`)}
      </p>
      <div className="flex flex-wrap gap-3">
        {total.alertsCreated + total.alertsUpdated + total.repeated > 0 ? (
          <ButtonLink to={`/alerts?${new URLSearchParams({ ...period }).toString()}`} icon={Bell}>
            {t('ingest.result.seeAlerts')}
          </ButtonLink>
        ) : null}
        <ButtonLink to={`/events?${events.toString()}`} icon={Search}>
          {t('ingest.result.seeEvents')}
        </ButtonLink>
      </div>
    </>
  );
}

/** Why the first lines that were not taken were not. */
function Refused({ upload: { file, sent } }: { upload: Upload }) {
  const { t } = useTranslation();
  const format = useFormat();
  const refusal = useRefusal();
  return (
    <div className="flex flex-col gap-1.5">
      <p className="text-small font-bold break-all text-fg">
        {t('ingest.result.rejections', { name: file.name })}
      </p>
      <ul className="rounded-control border border-line bg-code px-3 py-2 text-small break-words text-fg">
        {sent.summary.rejections.map(({ line, reason }) => (
          <li key={line}>
            <strong className="font-bold">
              {t('ingest.result.line', { line: format.number(line) })}
            </strong>{' '}
            {refusal(reason)}
          </li>
        ))}
      </ul>
    </div>
  );
}
