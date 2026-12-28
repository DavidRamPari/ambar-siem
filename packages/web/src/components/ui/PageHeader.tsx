import { clsx } from 'clsx';
import type { ReactNode } from 'react';

interface PageHeaderProps {
  title: ReactNode;
  /** The question the page answers, in one sentence. */
  description?: ReactNode;
  /** Small context above the title: a breadcrumb link, badges. */
  eyebrow?: ReactNode;
  actions?: ReactNode;
  /** Beside the title, outside the heading (a badge such as "Experimental"). */
  titleAside?: ReactNode;
}

export function PageHeader({ title, description, eyebrow, actions, titleAside }: PageHeaderProps) {
  return (
    // Direction D: the title at 24 px, one sentence under it, and the page's main action or
    // its time controls at the top right.
    <header className="mb-4 flex sm:mb-6 flex-wrap items-start justify-between gap-x-6 gap-y-3">
      <div className="min-w-0 max-w-3xl">
        {eyebrow ? <div className="mb-2">{eyebrow}</div> : null}
        {titleAside ? (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <h1 className="text-title font-bold text-balance break-words text-fg">{title}</h1>
            {titleAside}
          </div>
        ) : (
          <h1 className="text-title font-bold text-balance break-words text-fg">{title}</h1>
        )}
        {description ? (
          // The sentence that introduces a page waits for a wider screen: on a phone it took two
          // lines above everything else. Facts (an alert's level and status) always show.
          <p
            className={clsx('mt-1 text-muted', typeof description === 'string' && 'max-sm:hidden')}
          >
            {description}
          </p>
        ) : null}
      </div>
      {actions ? (
        // On one line below: a range of one's own has its two dates under their names.
        <div className="flex flex-wrap items-end gap-2 sm:pt-1.5">{actions}</div>
      ) : null}
    </header>
  );
}
