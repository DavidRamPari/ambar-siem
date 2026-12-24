import { ChevronRight } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

/** "Rules › the rule's title › Change": the way back to the list, and where the page sits. */
export function RuleBreadcrumb({
  rule,
  current,
}: {
  /** The rule that the page is a part of. */
  rule?: { to: string; title: string };
  current?: string;
}) {
  const { t } = useTranslation();
  return (
    <nav aria-label={t('common.breadcrumb')}>
      <ol className="flex min-w-0 items-center gap-1.5 text-small text-muted">
        <li className="shrink-0">
          <Link to="/rules" className={LINK}>
            {t('pages.rules.title')}
          </Link>
        </li>
        {rule ? (
          <li className="flex min-w-0 items-center gap-1.5">
            <Separator />
            <Link to={rule.to} className={`truncate ${LINK}`}>
              {rule.title}
            </Link>
          </li>
        ) : null}
        {current ? (
          <li className="flex min-w-0 items-center gap-1.5">
            <Separator />
            <span aria-current="page" className="truncate">
              {current}
            </span>
          </li>
        ) : null}
      </ol>
    </nav>
  );
}

function Separator() {
  return <ChevronRight aria-hidden="true" strokeWidth={1.8} className="size-3.5 shrink-0" />;
}
