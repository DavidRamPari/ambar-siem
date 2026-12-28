/**
 * Side drawer (modal dialog): focus moves inside on open, Tab is trapped, Escape and the
 * backdrop close it, and focus returns to the element that opened it (ARCHITECTURE §11), or to
 * the page when that element is not there any more.
 */
import { clsx } from 'clsx';
import { X } from 'lucide-react';
import { useEffect, useId, useRef, type KeyboardEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

interface DrawerProps {
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  /** Small text above the title ("Step 1 of 2", "New connector"): direction D's panel head. */
  eyebrow?: ReactNode;
  /** Under the title, inside the head (an assistant's steps). */
  head?: ReactNode;
  /** The 452 px panel of direction D's assistants instead of the wide drawer. */
  narrow?: boolean;
}

export function Drawer({ title, onClose, children, eyebrow, head, narrow = false }: DrawerProps) {
  const { t } = useTranslation();
  const titleId = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeRef.current?.focus();
    return () => {
      if (opener?.isConnected) opener.focus();
      // What opened it can be gone, as the row of a host that was retired from here. Then the
      // keyboard goes on from the page, as after going to another one, and not from its top.
      else document.getElementById('main')?.focus({ preventScroll: true });
    };
  }, []);

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'Escape') {
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key !== 'Tab' || !panelRef.current) return;
    const focusable = [...panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE)];
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (!first || !last) return;
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex justify-end" onKeyDown={onKeyDown}>
      <div className="absolute inset-0 bg-black/70" aria-hidden="true" onClick={onClose} />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={clsx(
          'relative flex h-full w-full animate-drawer-in flex-col border-l bg-raised',
          narrow ? 'max-w-[452px] border-line' : 'max-w-2xl border-line-strong',
        )}
      >
        {eyebrow === undefined ? (
          <div className="flex items-center justify-between gap-3 border-b border-line px-5 py-3">
            <h2 id={titleId} className="min-w-0 truncate text-lead font-semibold text-fg">
              {title}
            </h2>
            <button
              ref={closeRef}
              type="button"
              onClick={onClose}
              className="grid size-10 place-items-center rounded-control text-fg transition-colors duration-100 hover:bg-hover active:translate-y-px active:bg-pressed"
              aria-label={t('common.close')}
            >
              <X aria-hidden="true" strokeWidth={1.75} className="size-5" />
            </button>
          </div>
        ) : (
          <div className="border-b border-line px-[18px] pt-3.5 pb-3.5">
            <div className="-mr-1.5 mb-1.5 flex items-center justify-between gap-3 text-small text-muted">
              <span>{eyebrow}</span>
              <button
                ref={closeRef}
                type="button"
                onClick={onClose}
                className="grid size-8 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:translate-y-px active:bg-pressed"
                aria-label={t('common.close')}
              >
                <X aria-hidden="true" strokeWidth={1.75} className="size-[18px]" />
              </button>
            </div>
            <h2 id={titleId} className="text-[18px] leading-6 font-bold text-fg">
              {title}
            </h2>
            {head}
          </div>
        )}
        <div
          className={clsx(
            'relative flex-1 overflow-y-auto',
            // What takes the focus is brought into view above the footer, and not under it.
            eyebrow === undefined ? 'px-5 py-5' : 'scroll-pb-20 px-[18px] py-4',
          )}
        >
          {eyebrow === undefined ? (
            children
          ) : (
            <div className="flex min-h-full flex-col">{children}</div>
          )}
        </div>
      </div>
    </div>
  );
}

/**
 * The actions at the foot of a drawer with an `eyebrow` (direction D), kept in view while
 * its body scrolls. Put it last in the body, inside the form it submits (so Enter in a
 * field submits it too), in a column that fills the body (`flex flex-1 flex-col`).
 */
export function DrawerFooter({ children }: { children: ReactNode }) {
  return (
    <div className="sticky -bottom-4 z-10 -mx-[18px] mt-auto -mb-4 border-t border-line bg-raised px-[18px] pt-3 pb-3.5">
      {children}
    </div>
  );
}
