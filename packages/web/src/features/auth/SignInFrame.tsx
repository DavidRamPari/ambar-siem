/**
 * The frame of the pages outside the dashboard (S50-05): language and theme at the top, the
 * logo centred above a raised panel with the title, and the licences at the foot.
 */
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Lockup } from '../../components/brand/Wordmark';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { LanguageToggle } from '../../components/ui/LanguageToggle';
import { ThemeToggle } from '../../components/ui/ThemeToggle';
import { SOURCE_URL } from '../../lib/links';

export function SignInFrame({
  title,
  hint,
  pitch,
  children,
}: {
  title: string;
  hint: string;
  /** One sentence under the logo, for whoever arrives. */
  pitch?: string;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex flex-wrap justify-end gap-3 px-4 py-4 md:px-8">
        <LanguageToggle showLabel={false} compact />
        <ThemeToggle showLabel={false} compact />
      </header>
      <main id="main" className="flex flex-1 justify-center px-4 pt-[3vh] pb-16">
        <div className="flex w-full max-w-[420px] flex-col gap-7">
          <div className="flex flex-col items-center gap-4 text-center">
            <Lockup size="xl" />
            {pitch ? <p className="max-w-[28rem] text-lead text-muted">{pitch}</p> : null}
          </div>
          <section
            aria-labelledby="sign-in-title"
            className="rounded-frame border border-frame bg-raised px-5 py-6 sm:px-[30px] sm:py-7"
          >
            <h1 id="sign-in-title" className="text-title font-bold text-fg">
              {title}
            </h1>
            <p className="mt-1 mb-6 text-muted">{hint}</p>
            {children}
          </section>
          {/* AGPL-3.0 section 13: whoever runs a modified version offers its users the source;
              this link is where a fork points to its own (docs/decisions/S49.md). */}
          <p className="text-small text-muted">
            {t('auth.login.footer')}{' '}
            <ExternalLink href={SOURCE_URL}>{t('auth.login.source')}</ExternalLink>
          </p>
        </div>
      </main>
    </div>
  );
}
