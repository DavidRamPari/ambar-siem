/** What a destination is told (S34), when, and in which language. */
import { LEVELS, type Level } from '@centinela/shared';
import { useMemo, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Checkbox,
  SelectField,
  Segmented,
  TextField,
  ToggleChips,
} from '../../components/ui/Fields';
import { useFormat } from '../../lib/format';
import { levelsFrom, outsideOf, type Draft } from './drafts';
import type { FieldsProps } from './ServiceFields';
import { weekday } from './words';

const DAYS = ['1', '2', '3', '4', '5', '6', '7'] as const;

/** Those that the browser knows, and the one that it has if it is not among them. */
const timeZones = (current: string): string[] =>
  [...new Set([...Intl.supportedValuesOf('timeZone'), 'UTC', current])].toSorted();

export function RulesFields({ draft, onChange, invalid }: FieldsProps) {
  const { t } = useTranslation();
  const { locale } = useFormat();
  const zones = useMemo(() => timeZones(draft.timeZone), [draft.timeZone]);
  const told = levelsFrom(draft.level);
  return (
    <>
      <Part title={t('notifications.rules.what')}>
        <SelectField
          label={t('notifications.rules.alerts')}
          value={draft.level}
          options={[
            ...LEVELS.toReversed().map((level) => ({
              value: level,
              label: t(`notifications.told.alerts.${level}`),
            })),
            { value: 'none', label: t('notifications.rules.noAlerts') },
          ]}
          onChange={(event) => onChange({ level: event.target.value as Level | 'none' })}
        />
        <Checkbox
          label={t('notifications.rules.cases')}
          checked={draft.cases}
          onChange={(event) => onChange({ cases: event.target.checked })}
        />
        <SelectField
          label={t('notifications.rules.summary.label')}
          value={draft.summary}
          options={(['none', 'day', 'week'] as const).map((value) => ({
            value,
            label: t(`notifications.rules.summary.${value}`),
          }))}
          onChange={(event) => onChange({ summary: event.target.value as Draft['summary'] })}
        />
        {draft.summary === 'none' ? null : (
          <TextField
            type="time"
            label={t('notifications.rules.summaryAt')}
            value={draft.summaryAt}
            aria-invalid={invalid === 'summaryAt' || undefined}
            onChange={(event) => onChange({ summaryAt: event.target.value })}
            className="w-40"
          />
        )}
      </Part>
      <Part title={t('notifications.rules.when')}>
        <Segmented
          showLabel={false}
          label={t('notifications.rules.when')}
          value={draft.working ? 'working' : 'always'}
          options={(['always', 'working'] as const).map((value) => ({
            value,
            label: t(`notifications.rules.hours.${value}`),
          }))}
          onChange={(value) => onChange({ working: value === 'working' })}
        />
        {draft.working ? (
          <>
            <ToggleChips
              label={t('notifications.rules.days')}
              options={DAYS.map((day) => ({ value: day, label: weekday(Number(day), locale) }))}
              selected={DAYS.filter((day) => draft.days.includes(Number(day)))}
              onChange={(days) => onChange({ days: days.map(Number) })}
            />
            <div className="flex gap-4">
              {(['begins', 'ends'] as const).map((edge) => (
                <TextField
                  key={edge}
                  type="time"
                  label={t(`notifications.rules.${edge}`)}
                  value={draft[edge]}
                  aria-invalid={invalid === 'hours' || undefined}
                  onChange={(event) => onChange({ [edge]: event.target.value })}
                  className="w-40"
                />
              ))}
            </div>
            {told.length === 0 ? null : (
              <SelectField
                label={t('notifications.rules.outside')}
                value={outsideOf(draft)}
                options={[
                  { value: 'none', label: t('notifications.rules.allWait') },
                  ...told.map((level) => ({
                    value: level,
                    label: t(`notifications.rules.goes.${level}`),
                  })),
                ]}
                onChange={(event) => onChange({ outside: event.target.value as Level | 'none' })}
              />
            )}
            <p className="text-small text-muted">{t('notifications.rules.waits')}</p>
          </>
        ) : null}
        {draft.working || draft.summary !== 'none' ? (
          <SelectField
            label={t('notifications.rules.timeZone')}
            value={draft.timeZone}
            options={zones.map((zone) => ({ value: zone, label: zone.replaceAll('_', ' ') }))}
            aria-invalid={invalid === 'timeZone' || undefined}
            onChange={(event) => onChange({ timeZone: event.target.value })}
          />
        ) : null}
      </Part>
      <Part title={t('notifications.rules.how')}>
        <Segmented
          label={t('notifications.rules.language')}
          value={draft.language}
          options={[
            { value: 'en', label: t('language.en'), lang: 'en' },
            { value: 'es', label: t('language.es'), lang: 'es' },
          ]}
          onChange={(language) => onChange({ language })}
        />
        <TextField
          type="url"
          label={t('notifications.rules.dashboardUrl')}
          hint={t('notifications.rules.dashboardUrlHint')}
          value={draft.dashboardUrl}
          maxLength={2048}
          spellCheck={false}
          autoCapitalize="none"
          autoComplete="off"
          aria-invalid={invalid === 'dashboardUrl' || undefined}
          onChange={(event) => onChange({ dashboardUrl: event.target.value })}
        />
      </Part>
    </>
  );
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-3 border-t border-line pt-4">
      <h3 className="font-bold text-fg">{title}</h3>
      {children}
    </section>
  );
}
