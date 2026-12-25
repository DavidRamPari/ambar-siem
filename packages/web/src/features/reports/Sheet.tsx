/**
 * The paper of a report (S35): the same on a screen and printed. It is read by people who do not
 * use the dashboard, so it says by itself what it is, when it was made, by whom and in which time
 * zone its times are.
 */
import type { License } from '@centinela/shared';
import { Printer } from 'lucide-react';
import { createContext, useContext, useId, type ComponentProps, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Lockup } from '../../components/brand/Wordmark';
import { Button } from '../../components/ui/Button';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { useFormat } from '../../lib/format';
import { LicenseValue } from '../alerts/RulePanel';
import { useSession } from '../auth/hooks';

/** 1 when the title of the paper is the one of the page; 2 when it is under it. */
const TitleLevel = createContext<1 | 2>(1);

/** A heading of the paper, so many steps below its title. */
export function SheetHeading({ below, ...props }: { below: 0 | 1 | 2 } & ComponentProps<'h1'>) {
  const level = useContext(TitleLevel) + below;
  const Heading = level === 1 ? 'h1' : level === 2 ? 'h2' : level === 3 ? 'h3' : 'h4';
  return <Heading {...props} />;
}

export function PrintButton() {
  const { t } = useTranslation();
  return (
    <Button variant="primary" icon={Printer} onClick={() => window.print()}>
      {t('reports.print')}
    </Button>
  );
}

export function Sheet({
  kind,
  level = 1,
  title,
  about,
  at,
  timeZone,
  byAi,
  children,
}: {
  /** What this paper is: "Incident report". */
  kind: string;
  level?: 1 | 2;
  title: string;
  /** Under the title: which case it is, or how bad it was. */
  about?: ReactNode;
  at: string;
  timeZone: string;
  /** Whether something in it was written with AI, which it has to say. */
  byAi: boolean;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const session = useSession();
  const by = session.data?.name || session.data?.username;
  return (
    <TitleLevel value={level}>
      {/* The colours say how bad something is, so they are printed too. */}
      <article className="mx-auto max-w-[860px] rounded-panel border border-line bg-raised px-5 py-6 [print-color-adjust:exact] sm:px-12 sm:py-10 print:max-w-none print:rounded-none print:border-0 print:bg-transparent print:p-0">
        <div className="mb-8 flex items-center justify-between gap-4 border-b border-line-strong pb-4 print:mb-6">
          <Lockup size="md" />
          <p className="text-right text-muted">{kind}</p>
        </div>
        <header className="mb-8 print:mb-6">
          <SheetHeading below={0} className="text-title font-bold text-balance break-words text-fg">
            {title}
          </SheetHeading>
          {about}
        </header>
        <div className="flex flex-col gap-9 print:gap-5">{children}</div>
        <footer className="mt-10 break-before-avoid break-inside-avoid border-t border-line-strong pt-4 text-small text-muted print:mt-4 print:pt-2">
          <p>
            {by === undefined ? null : `${t('reports.made', { date: format.dateTime(at), by })} `}
            {t('reports.zone', { zone: timeZone })}
            {byAi ? ` ${t('reports.ai')}` : ''}
          </p>
        </footer>
      </article>
    </TitleLevel>
  );
}

export function SheetSection({
  title,
  aside,
  children,
}: {
  title: string;
  aside?: string;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="min-w-0">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-4 break-after-avoid">
        <SheetHeading below={1} id={id} className="text-lead font-bold text-fg">
          {title}
        </SheetHeading>
        {aside === undefined ? null : <p className="text-small text-muted">{aside}</p>}
      </div>
      {children}
    </section>
  );
}

/** Whoever wrote a rule, where it is and under which license, as the DRL asks. */
export function RuleBy({
  author,
  url,
  license,
}: {
  author: string | null;
  url: string | null;
  license: License | null;
}) {
  const { t } = useTranslation();
  if (author === null && license === null) return null;
  return (
    <p className="text-small text-muted">
      {author === null ? null : (
        <>
          {url === null ? (
            t('reports.ruleBy', { author })
          ) : (
            <ExternalLink href={url}>{t('reports.ruleBy', { author })}</ExternalLink>
          )}{' '}
        </>
      )}
      {license === null ? null : (
        <>
          {t('reports.license')} <LicenseValue license={license} />
        </>
      )}
    </p>
  );
}
