/**
 * The paper of a report (S35): the same on a screen and printed. It is read by people who do not
 * use the dashboard, so it says by itself what it is, when it was made, by whom and in which time
 * zone its times are.
 */
import type { License } from '@centinela/shared';
import { clsx } from 'clsx';
import { Printer } from 'lucide-react';
import {
  createContext,
  useContext,
  useId,
  useState,
  type ComponentProps,
  type ReactNode,
} from 'react';
import { useTranslation } from 'react-i18next';
import { Lockup } from '../../components/brand/Wordmark';
import { Button } from '../../components/ui/Button';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { TextArea } from '../../components/ui/Fields';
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
  together = false,
  children,
}: {
  title: string;
  aside?: string;
  /** Short and of one piece: it goes whole to the page where it fits. */
  together?: boolean;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section aria-labelledby={id} className={clsx('min-w-0', together && 'break-inside-avoid')}>
      <div className="keep-with-next mb-3">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4">
          <SheetHeading below={1} id={id} className="text-lead font-bold text-fg">
            {title}
          </SheetHeading>
          {aside === undefined ? null : <p className="text-small text-muted">{aside}</p>}
        </div>
      </div>
      {children}
    </section>
  );
}

interface Written {
  ruleId: string;
  title: string;
  author: string | null;
  url: string | null;
  license: License | null;
}

/**
 * Whoever wrote each rule, where it is and under which license, as the DRL asks. They go together
 * at the end: whoever reads a report wants to know what happened first (S54).
 */
export function RulesBy({ rules }: { rules: readonly Written[] }) {
  const { t } = useTranslation();
  const known = rules.filter(({ author, license }) => author !== null || license !== null);
  if (known.length === 0) return null;
  return (
    <SheetSection title={t('reports.rulesBy')}>
      <ul className="flex flex-col gap-1 text-small text-muted">
        {known.map(({ ruleId, title, author, url, license }) => (
          <li key={ruleId} className="break-inside-avoid break-words">
            {url === null ? title : <ExternalLink href={url}>{title}</ExternalLink>}
            {author === null ? null : `, ${t('reports.writtenBy', { author })}`}
            {license === null ? null : (
              <>
                {'. '}
                {t('reports.license')} <LicenseValue license={license} />
              </>
            )}
          </li>
        ))}
      </ul>
    </SheetSection>
  );
}

/**
 * Some lines of whoever hands the report over, which are printed with it and stay nowhere (S54):
 * the numbers do not say what the boss has to know.
 */
export function OwnWords({ hint }: { hint: string }) {
  const { t } = useTranslation();
  const [text, setText] = useState('');
  return (
    <div className="mb-4">
      <div className="print:hidden">
        <TextArea
          label={t('reports.own')}
          hint={hint}
          rows={2}
          maxLength={2_000}
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
      </div>
      {text.trim() === '' ? null : (
        <p className="hidden max-w-[70ch] text-lead break-words whitespace-pre-wrap text-fg print:block">
          {text.trim()}
        </p>
      )}
    </div>
  );
}
