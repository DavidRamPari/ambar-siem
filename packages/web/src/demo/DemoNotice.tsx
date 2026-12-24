import { useTranslation } from 'react-i18next';
import { ExternalLink } from '../components/ui/ExternalLink';
import { SOURCE_URL } from '../lib/links';

/** On each page of the demo on the web, for whoever takes its data for real. */
export function DemoNotice() {
  const { t } = useTranslation();
  return (
    <aside
      aria-label={t('demo.name')}
      className="mb-5 rounded-control border border-line bg-raised px-3.5 py-2 text-caption text-muted"
    >
      {t('demo.what')} <ExternalLink href={SOURCE_URL}>{t('demo.source')}</ExternalLink>
    </aside>
  );
}
