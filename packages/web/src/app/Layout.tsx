import { clsx } from 'clsx';
import { Search } from 'lucide-react';
import { Suspense, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, NavLink, Outlet, ScrollRestoration, useLocation, useMatch } from 'react-router';
import { Lockup } from '../components/brand/Wordmark';
import { Mark } from '../components/brand/Mark';
import { LoadingState } from '../components/ui/States';
import { ToastProvider } from '../components/ui/Toasts';
import { DemoNotice } from '../demo/DemoNotice';
import { IS_DEMO } from '../demo/is-demo';
import { useStatus } from '../features/health/hooks';
import { inShort } from '../features/health/says';
import { useFreshAlerts } from '../features/live/live-context';
import { UploadsProvider } from '../features/ingest/UploadsProvider';
import { LiveUpdates } from '../features/live/LiveUpdates';
import { useKeepFocus } from '../lib/keep-focus';
import { usePhone } from '../lib/media';
import { TO_SEARCH } from '../lib/to-search';
import { BOTTOM_ITEMS, MORE_ICON, useNewAlertCount, type NavItem } from './nav-items';
import { CountPill, RailFoot, RailNav } from './navigation';

/**
 * Direction D's frame (DESIGN.md §5). From 1024 px: a 240 px side bar with the brand, the
 * menu in three groups and, at its foot, the system status, preferences and account; then
 * the workspace. Narrower: a top bar with the mark and a bottom bar with Overview, Alerts,
 * Events and More (S50-01). Toasts and live updates live here, inside the router, so toasts
 * can link to pages. On paper there is only the page (S35).
 */
export function Layout() {
  return (
    <ToastProvider>
      <UploadsProvider>
        <LiveUpdates>
          <Shell />
        </LiveUpdates>
      </UploadsProvider>
    </ToastProvider>
  );
}

function Shell() {
  const { t } = useTranslation();
  const newAlerts = useNewAlertCount();
  const lit = useFreshAlerts().size > 0;
  // On a phone the bottom of an alert belongs to its own actions, as in the mock-ups; the way
  // back is at the top (S50b-09).
  const phone = usePhone();
  const actionsAtFoot = useMatch('/alerts/:id') !== null && phone;
  useKeepFocus();
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);
  const shown = useRef(pathname);
  useEffect(() => {
    if (shown.current === pathname) return;
    shown.current = pathname;
    // What had the focus went with the page before, and the keyboard goes on from this one.
    if (document.activeElement === document.body) main.current?.focus({ preventScroll: true });
  }, [pathname]);

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_minmax(0,1fr)] print:block print:min-h-0">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-control focus:bg-accent focus:px-3 focus:py-2 focus:font-semibold focus:text-accent-fg"
      >
        {t('app.skipToContent')}
      </a>

      <header className="sticky top-0 z-20 flex h-12 items-center justify-between gap-3 border-b border-line bg-bg px-3 lg:hidden print:hidden">
        <Link to="/" className="grid size-10 place-items-center rounded-control">
          <Mark size={24} title={t('app.name')} lit={lit} />
        </Link>
        <Link
          to="/events"
          state={TO_SEARCH}
          className="grid size-10 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg"
        >
          <Search aria-hidden="true" strokeWidth={1.8} className="size-5" />
          <span className="sr-only">{t('app.searchEvents')}</span>
        </Link>
      </header>

      {/* The wrapper runs the full page height, so the side bar's edge line does too. */}
      <div className="hidden lg:block lg:border-r lg:border-line print:hidden">
        {/* In a window that is short only the links scroll: how Ámbar is, the preferences and the
            way out are always in sight (S54). */}
        <aside className="sticky top-0 flex h-screen flex-col bg-bg">
          <div className="px-5 pt-[22px] pb-5 [@media(max-height:885px)]:pt-3.5 [@media(max-height:885px)]:pb-3">
            <Link to="/" className="inline-block rounded-control">
              <Lockup size="rail" lit={lit} />
            </Link>
          </div>
          <RailNav newAlerts={newAlerts} />
          <RailFoot className="mt-auto border-t border-line px-5 pt-3 pb-4 [@media(max-height:885px)]:gap-2 [@media(max-height:885px)]:py-2" />
        </aside>
      </div>

      <main
        ref={main}
        id="main"
        tabIndex={-1}
        className="min-w-0 px-4 pt-5 pb-28 sm:px-6 lg:px-7 lg:pt-6 lg:pb-16 xl:px-8 focus-visible:outline-none print:p-0"
      >
        <div className="mx-auto max-w-[1480px]">
          {IS_DEMO ? <DemoNotice /> : null}
          <Suspense fallback={<LoadingState />}>
            <Outlet />
          </Suspense>
        </div>
      </main>

      {actionsAtFoot ? null : <BottomBar newAlerts={newAlerts} />}
      {/* Another page opens at its top, and going back returns to where one was. */}
      <ScrollRestoration />
    </div>
  );
}

/**
 * The phone's bottom bar: Overview, Alerts with its count, Events and More, which has a mark while
 * something is wrong with the server: what it is is behind it, at the foot of the menu.
 */
function BottomBar({ newAlerts }: { newAlerts: number | undefined }) {
  const { t } = useTranslation();
  const problems = useStatus().data?.problems ?? [];
  const items: ReadonlyArray<NavItem & { label: string }> = [
    ...BOTTOM_ITEMS.map((item) => ({ ...item, label: t(`nav.${item.key}`) })),
    { to: '/more', key: 'overview', icon: MORE_ICON, label: t('nav.more') },
  ];
  return (
    <nav
      aria-label={t('app.bottomNavigation')}
      className="fixed inset-x-0 bottom-0 z-20 border-t border-line bg-bg pb-[env(safe-area-inset-bottom)] lg:hidden print:hidden"
    >
      <ul className="grid grid-cols-4">
        {items.map((item) => {
          const Icon = item.icon;
          return (
            <li key={item.to}>
              <NavLink
                to={item.to}
                end={item.to === '/'}
                className={({ isActive }) =>
                  clsx(
                    'relative flex h-14 flex-col items-center justify-center gap-0.5 text-caption transition-colors duration-100',
                    isActive
                      ? 'font-bold text-fg before:absolute before:inset-x-6 before:top-0 before:h-[3px] before:rounded-b-sm before:bg-accent-edge'
                      : 'text-muted hover:text-fg',
                  )
                }
              >
                <span className="relative">
                  <Icon aria-hidden="true" strokeWidth={1.8} className="size-5" />
                  {item.to === '/alerts' && newAlerts !== undefined && newAlerts > 0 ? (
                    <CountPill
                      count={newAlerts}
                      className="absolute -top-2 left-3 px-[5px] text-[11px] leading-4"
                    />
                  ) : null}
                  {item.to === '/more' && problems.length > 0 ? (
                    <span
                      aria-hidden="true"
                      className="absolute -top-0.5 -right-1.5 size-2 rounded-full bg-danger"
                    />
                  ) : null}
                </span>
                {item.label}
                {item.to === '/more' && problems.length > 0 ? (
                  <span className="sr-only">{`, ${inShort(problems, t)}`}</span>
                ) : null}
              </NavLink>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
