import { ChevronRight } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { PageHeader } from '../components/ui/PageHeader';
import { useDocumentTitle } from '../lib/document-title';
import { MORE_GROUPS, useOwnGroups } from './nav-items';
import { RailFoot } from './navigation';

/**
 * "More" on a phone (DTelMas): the pages that are not in the bottom bar, by group, then the
 * system status, preferences and account that the side bar keeps at its foot. It is a page,
 * not a menu, so the back button and the bottom bar work as everywhere else.
 */
export default function MorePage() {
  const { t } = useTranslation();
  useDocumentTitle(t('nav.more'));
  const groups = useOwnGroups(MORE_GROUPS);
  return (
    <section>
      <PageHeader title={t('nav.more')} />
      <div className="flex flex-col gap-6">
        {groups.map((group) => (
          <section key={group.key} aria-labelledby={`more-${group.key}`}>
            <h2 id={`more-${group.key}`} className="mb-2 text-lead font-bold text-fg">
              {t(`nav.groups.${group.key}`)}
            </h2>
            <ul className="overflow-hidden rounded-panel border border-line bg-raised">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.key} className="border-b border-line last:border-b-0">
                    <Link
                      to={item.to}
                      className="flex min-h-12 items-center gap-3 px-3.5 text-fg transition-colors duration-100 hover:bg-hover active:bg-pressed"
                    >
                      <Icon aria-hidden="true" strokeWidth={1.8} className="size-[18px] shrink-0" />
                      <span className="flex-1">{t(`nav.${item.key}`)}</span>
                      <ChevronRight aria-hidden="true" className="size-4 text-faint" />
                    </Link>
                  </li>
                );
              })}
            </ul>
          </section>
        ))}
        <RailFoot className="rounded-panel border border-line bg-raised p-3.5" />
      </div>
    </section>
  );
}
