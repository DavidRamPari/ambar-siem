import { clsx } from 'clsx';
import { useId, type ReactNode } from 'react';

interface PanelProps {
  title: ReactNode;
  /** Small text or a link at the right of the title ("By hour", "See the 6 hosts"). */
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
  as?: 'h2' | 'h3';
}

/**
 * A raised panel of direction D (DESIGN.md §5): 10 px corners, a hairline border, the title
 * at the top left and a note or link at the top right. The page's one framed area keeps
 * `answer-frame`; the panels under it use this.
 */
export function Panel({ title, aside, children, className, as: Heading = 'h2' }: PanelProps) {
  const id = useId();
  return (
    <section
      aria-labelledby={id}
      className={clsx(
        'flex min-w-0 flex-col rounded-panel border border-line bg-raised px-4 py-4',
        className,
      )}
    >
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <Heading id={id} className="text-lead font-bold text-fg">
          {title}
        </Heading>
        {aside ? <div className="text-small text-muted">{aside}</div> : null}
      </div>
      {children}
    </section>
  );
}
