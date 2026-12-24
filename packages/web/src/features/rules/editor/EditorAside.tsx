/** Beside the text of a rule: what it will do, the fields of its logs and the texts it has had. */
import type { RuleCheck, RuleMeta, RuleVersion } from '@centinela/shared';
import { Check, Unplug } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { SeverityBadge } from '../../../components/ui/Badges';
import { Panel } from '../../../components/ui/Panel';
import { LoadingState, ErrorState } from '../../../components/ui/States';
import { useFormat } from '../../../lib/format';
import { TechniqueList } from '../../attack/TechniqueList';
import { useRuleVersions } from './hooks';

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

/** What Ámbar understands of the text, once it has no errors. */
export function WhatItWillDo({ check, isNew }: { check: RuleCheck | undefined; isNew: boolean }) {
  const { t } = useTranslation();
  const rule = check?.rule ?? null;
  return (
    <Panel title={t('ruleEditor.does.title')}>
      {rule === null || check === undefined ? (
        <p className="text-muted">{t('ruleEditor.does.pending')}</p>
      ) : (
        <div className="flex flex-col gap-3.5">
          <p className="flex flex-wrap items-baseline gap-x-2 text-fg">
            {t('ruleEditor.does.raises')} <SeverityBadge level={rule.level} />
          </p>
          {rule.techniques.length > 0 ? (
            <TechniqueList techniques={rule.techniques} tactics={rule.tactics} />
          ) : null}
          {rule.type === 'sigma' ? <Logs logs={check.logs} /> : null}
          {check.silences.length > 0 ? (
            <div className="text-fg">
              <p>{t('ruleEditor.does.silences', { count: check.silences.length })}</p>
              <ul className="mt-1 flex list-disc flex-col gap-1 pl-4 marker:text-muted">
                {check.silences.map(({ id, title }) => (
                  <li key={id}>
                    <Link to={`/rules/${encodeURIComponent(id)}`} className={LINK}>
                      {title}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {isNew ? <p className="text-muted">{t('ruleEditor.does.startsOff')}</p> : null}
        </div>
      )}
    </Panel>
  );
}

function Logs({ logs }: { logs: RuleCheck['logs'] }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (logs?.arrive) {
    return (
      <p className="flex items-start gap-2 text-fg">
        <Check
          aria-hidden="true"
          strokeWidth={2.5}
          className="mt-0.5 size-4 shrink-0 text-ok"
        />
        {t('ruleEditor.does.logsArrive')}
      </p>
    );
  }
  const names = (logs?.feeds ?? []).map((feed) => t(`feeds.${feed}.name`));
  const feeds = format
    .list(names)
    .map(({ value }) => value)
    .join('');
  return (
    <p className="flex items-start gap-2 text-fg">
      <Unplug aria-hidden="true" strokeWidth={2} className="mt-0.5 size-4 shrink-0 text-warn" />
      <span>
        {names.length === 0
          ? t('ruleEditor.does.logsUnknown')
          : t('ruleEditor.does.logsMissing', { feeds })}{' '}
        <Link to="/attack?view=coverage" className={`whitespace-nowrap ${LINK}`}>
          {t('ruleDetail.whatToConnect')}
        </Link>
      </span>
    </p>
  );
}

const FIRST_FIELDS = 24;

/** The names of the fields that the text can ask for, each one to be written in it. */
export function FieldsOfItsLogs({
  fields,
  onInsert,
}: {
  fields: readonly string[];
  onInsert: (field: string) => void;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const [all, setAll] = useState(false);
  if (fields.length === 0) return null;
  const shown = all ? fields : fields.slice(0, FIRST_FIELDS);
  return (
    <Panel title={t('ruleEditor.fields.title')}>
      <p className="mb-3 text-small text-muted">{t('ruleEditor.fields.hint')}</p>
      <ul className="flex flex-wrap gap-1.5">
        {shown.map((field) => (
          <li key={field} className="min-w-0">
            <button
              type="button"
              aria-label={t('ruleEditor.fields.insert', { field })}
              onClick={() => onInsert(field)}
              className="rounded-badge border border-line bg-chip px-1.5 py-1 text-left font-mono text-caption text-fg [overflow-wrap:anywhere] hover:border-line-hover hover:bg-hover active:bg-pressed"
            >
              {field}
            </button>
          </li>
        ))}
      </ul>
      {fields.length > shown.length ? (
        <button
          type="button"
          onClick={() => setAll(true)}
          className={`mt-3 self-start text-small ${LINK}`}
        >
          {t('ruleEditor.fields.more', { value: format.number(fields.length) })}
        </button>
      ) : null}
    </Panel>
  );
}

/** Every text that the rule has had, the newest first, to go back to one of them. */
export function Versions({
  rule,
  current,
  onUse,
}: {
  rule: Pick<RuleMeta, 'id'>;
  /** The version whose text the rule has now. */
  current: number;
  onUse: (version: RuleVersion & { source: string }) => void;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const versions = useRuleVersions(rule.id);
  return (
    <Panel title={t('ruleEditor.versions.title')}>
      <p className="mb-3 text-small text-muted">{t('ruleEditor.versions.hint')}</p>
      {versions.data === undefined ? (
        versions.isError ? (
          <ErrorState error={versions.error} onRetry={() => versions.refetch()} />
        ) : (
          <LoadingState />
        )
      ) : (
        <ol className="flex flex-col gap-3">
          {versions.data.items.map((version) => {
            const { source } = version;
            return (
              <li key={version.version} className="flex flex-col">
                <span className="text-fg">
                  {t('ruleEditor.versions.version', { version: version.version })}
                  {version.version === current ? (
                    <span className="text-muted">, {t('ruleEditor.versions.current')}</span>
                  ) : null}
                </span>
                <span className="text-small text-muted">
                  <time dateTime={version.writtenAt} title={format.dateTime(version.writtenAt)}>
                    {t('ruleEditor.versions.by', {
                      who: version.writtenBy,
                      when: format.relative(version.writtenAt),
                    })}
                  </time>
                  {source === null ? `. ${t('ruleEditor.versions.deleted')}` : null}
                </span>
                {source === null || version.version === current ? null : (
                  <button
                    type="button"
                    onClick={() => onUse({ ...version, source })}
                    className={`self-start py-0.5 text-small ${LINK}`}
                  >
                    {t('ruleEditor.versions.use')}
                    <span className="sr-only">
                      {`: ${t('ruleEditor.versions.version', { version: version.version })}`}
                    </span>
                  </button>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </Panel>
  );
}
