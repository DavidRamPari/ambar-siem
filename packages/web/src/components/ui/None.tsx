import { useTranslation } from 'react-i18next';

/**
 * A fact without a value: a word and not a lone dash (DESIGN.md §3), a little fainter than a
 * value and never in the typeface of one. In Spanish it agrees with what is missing:
 * "Usuario: Ninguno", "IP de origen: Ninguna" (`feminine`).
 */
export function None({ feminine = false }: { feminine?: boolean }) {
  const { t } = useTranslation();
  return (
    <span className="text-faint">{feminine ? t('common.noneFeminine') : t('common.none')}</span>
  );
}
