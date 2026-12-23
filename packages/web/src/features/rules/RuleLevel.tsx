/**
 * The level that the alerts of a rule take (S26): the one its author gave it, or another that
 * was chosen here because of what the rule means in this network.
 */
import { LEVELS, levelSchema, type RuleMeta } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { useUpdateRule } from '../../api/hooks';
import { SelectField } from '../../components/ui/Fields';
import { useToasts } from '../../components/ui/toast-context';
import { describeError } from '../../lib/error-text';
import { useSingleFlight } from '../../lib/single-flight';

export function RuleLevel({ rule }: { rule: RuleMeta }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const update = useUpdateRule(rule.id);
  const flight = useSingleFlight();
  const own = rule.authorLevel ?? rule.level;
  const change = (value: string) => {
    const level = levelSchema.parse(value);
    flight.run(() =>
      update.mutateAsync(
        { level: level === own ? null : level },
        {
          onSuccess: (next) =>
            push({
              title: t('ruleDetail.levelToast', { level: t(`levels.${next.level}`) }),
            }),
          onError: (error) =>
            push({
              tone: 'error',
              title: t('ruleDetail.updateFailed'),
              description: describeError(t, error).action,
            }),
        },
      ),
    );
  };
  return (
    <div className="flex flex-col gap-1.5">
      <SelectField
        label={t('ruleDetail.level')}
        value={rule.level}
        disabled={flight.busy}
        onChange={(event) => change(event.target.value)}
        options={LEVELS.toReversed().map((level) => ({
          value: level,
          label:
            level === own
              ? t('ruleDetail.levelOwn', { level: t(`levels.${level}`) })
              : t(`levels.${level}`),
        }))}
      />
      <p className="text-small text-muted">{t('ruleDetail.levelHint')}</p>
    </div>
  );
}
