/**
 * What is shown when a page breaks, instead of the router's own screen, which has the error in
 * English and no way out. It takes the place of the page inside the frame, so the menu and
 * the rest of the dashboard still work.
 */
import { RotateCw } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link, useRouteError } from 'react-router';
import { Button } from '../components/ui/Button';
import { CodeBlock } from '../components/ui/CodeBlock';
import { useDocumentTitle } from '../lib/document-title';
import { PageFileMissing } from './page-files';

export function PageError({ reload = () => window.location.reload() }: { reload?: () => void }) {
  const { t } = useTranslation();
  const error = useRouteError();
  const kind = error instanceof PageFileMissing ? 'missing' : 'broken';
  const detail = error instanceof Error ? error.message : String(error);
  useDocumentTitle(t(`pages.error.${kind}.title`));
  return (
    <section role="alert">
      <h1 className="text-title font-bold text-balance text-fg">
        {t(`pages.error.${kind}.title`)}
      </h1>
      <p className="mt-1 max-w-prose text-muted">{t(`pages.error.${kind}.description`)}</p>
      <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-3">
        <Button variant="primary" icon={RotateCw} onClick={reload}>
          {t('pages.error.reload')}
        </Button>
        <Link
          to="/"
          className="text-link underline decoration-line-strong underline-offset-3 hover:decoration-link"
        >
          {t('pages.notFound.back')}
        </Link>
      </div>
      <h2 className="mt-7 mb-1.5 text-small text-muted">{t('pages.error.detail')}</h2>
      {/* It can quote a log, which is attacker-controlled: plain text, never markup. */}
      <CodeBlock text={detail} label={t('pages.error.detail')} className="max-w-prose" />
    </section>
  );
}
