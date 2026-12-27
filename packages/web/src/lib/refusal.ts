/** Why a line is no event, in the language of whoever reads it (S59). */
import { refusalOf } from '@centinela/shared';
import { useTranslation } from 'react-i18next';

/** What the server answers, said for a person; as it is when it is none of the ones it gives. */
export function useRefusal(): (reason: string) => string {
  const { t } = useTranslation();
  return (reason) => {
    const known = refusalOf(reason);
    return known === undefined ? reason : t(`refusals.${known.key}`, { detail: known.detail });
  };
}
