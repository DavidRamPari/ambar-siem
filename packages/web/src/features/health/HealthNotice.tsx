import { OctagonAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useStatus } from './hooks';
import { inShort, losesSomething } from './says';

/**
 * Above what needs attention, only while Ámbar is losing something: then "nothing new" may not be
 * true. What loses nothing is in the menu, where it does not come between somebody and an alert.
 */
export function HealthNotice() {
  const { t } = useTranslation();
  const problems = useStatus().data?.problems.filter(losesSomething) ?? [];
  if (problems.length === 0) return null;
  return (
    <p
      role="alert"
      className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 border-l-2 border-danger py-1 pl-3 text-fg"
    >
      <OctagonAlert aria-hidden="true" strokeWidth={2} className="size-4 shrink-0 text-danger" />
      <span className="font-bold">{inShort(problems, t)}</span>
      <Link
        to="/health"
        className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
      >
        {t('health.see')}
      </Link>
    </p>
  );
}
