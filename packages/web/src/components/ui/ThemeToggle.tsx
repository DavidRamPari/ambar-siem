import { useTranslation } from 'react-i18next';
import { setTheme, useTheme } from '../../lib/theme';
import { Segmented } from './Fields';

/** Light or dark (night blue); until someone chooses, the system's (S50-03). */
export function ThemeToggle({
  showLabel = true,
  compact = false,
}: {
  showLabel?: boolean;
  compact?: boolean;
}) {
  const { t } = useTranslation();
  const theme = useTheme();
  return (
    <Segmented
      label={t('theme.label')}
      showLabel={showLabel}
      value={theme}
      onChange={setTheme}
      compact={compact}
      options={[
        { value: 'light', label: t('theme.light') },
        { value: 'dark', label: t('theme.dark') },
      ]}
    />
  );
}
