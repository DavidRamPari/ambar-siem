import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { useToasts } from '../../components/ui/toast-context';
import { describeError } from '../../lib/error-text';

/**
 * Says that a button of a list could not do its work, where there is no room beside it. What was
 * not there any more is what one wanted, and the list says it.
 */
export function useFailure(): (error: unknown) => void {
  const { t } = useTranslation();
  const { push } = useToasts();
  return (error) => {
    if (error instanceof ApiError && error.status === 404) return;
    const { title, action } = describeError(t, error);
    push({ tone: 'error', title, description: action });
  };
}
