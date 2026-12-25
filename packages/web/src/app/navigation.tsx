/**
 * The pieces of direction D's menu (DESIGN.md §5): the side bar's links and groups, the
 * count on Alerts, and the system status, preferences and account at its foot.
 */
import { clsx } from 'clsx';
import { LogOut } from 'lucide-react';
import { useId, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, NavLink, useNavigate } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { ApiError } from '../api/client';
import { HealthBadge } from '../components/ui/HealthBadge';
import { LanguageToggle } from '../components/ui/LanguageToggle';
import { ThemeToggle } from '../components/ui/ThemeToggle';
import { useToasts } from '../components/ui/toast-context';
import { authKeys, useLogout, useSession } from '../features/auth/hooks';
import { useHosts } from '../features/hosts/hooks';
import { LiveIndicator } from '../features/live/LiveIndicator';
import { useSingleFlight } from '../lib/single-flight';
import { NAV_GROUPS, useOwnGroups, type NavItem } from './nav-items';

/** The count on Alerts: a pill in amber, read as "19 new". */
export function CountPill({ count, className }: { count: number; className?: string }) {
  const { t } = useTranslation();
  const shown = count > 99 ? '99+' : String(count);
  return (
    <span
      className={clsx(
        'rounded-[10px] bg-accent px-[7px] font-mono text-caption leading-5 font-bold text-accent-fg',
        className,
      )}
    >
      <span aria-hidden="true">{shown}</span>
      <span className="sr-only">{`, ${t('app.newCount', { count })}`}</span>
    </span>
  );
}

/** One item of the side bar. */
export function RailLink({ item, count }: { item: NavItem; count?: number }) {
  const { t } = useTranslation();
  const Icon = item.icon;
  return (
    <NavLink
      to={item.to}
      end={item.to === '/'}
      className={({ isActive }) =>
        clsx(
          'relative flex h-[34px] items-center gap-2.5 [@media(max-height:960px)]:h-[30px] rounded-control px-2.5 transition-colors duration-100',
          isActive
            ? 'bg-hover font-bold text-fg before:absolute before:inset-y-[7px] before:-left-2.5 before:w-[3px] before:rounded-r-sm before:bg-accent-edge'
            : 'text-muted hover:bg-hover hover:text-fg active:bg-pressed',
        )
      }
    >
      <Icon aria-hidden="true" strokeWidth={1.8} className="size-[17px] shrink-0" />
      {t(`nav.${item.key}`)}
      {count !== undefined && count > 0 ? <CountPill count={count} className="ml-auto" /> : null}
    </NavLink>
  );
}

export function RailNav({ newAlerts }: { newAlerts: number | undefined }) {
  const { t } = useTranslation();
  const groups = useOwnGroups(NAV_GROUPS);
  return (
    <nav aria-label={t('app.mainNavigation')} className="px-2.5">
      {groups.map((group) => (
        <NavGroup key={group.key} title={t(`nav.groups.${group.key}`)}>
          {group.items.map((item) => (
            <li key={item.key}>
              <RailLink item={item} count={item.key === 'alerts' ? newAlerts : undefined} />
            </li>
          ))}
        </NavGroup>
      ))}
    </nav>
  );
}

function NavGroup({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <div className="mt-3.5 first:mt-0">
      <h2 id={id} className="mb-0.5 px-2.5 text-caption font-bold text-rail-faint">
        {title}
      </h2>
      <ul aria-labelledby={id} className="flex flex-col">
        {children}
      </ul>
    </div>
  );
}

/** Hosts that went quiet, linked to Hosts; nothing when every host sends. */
export function SilentHosts() {
  const { t } = useTranslation();
  const hosts = useHosts();
  const silent = hosts.data?.items.filter((host) => host.status === 'silent').length ?? 0;
  if (silent === 0) return null;
  return (
    <Link to="/hosts" className="inline-flex items-center gap-2 text-small text-fg hover:underline">
      <span aria-hidden="true" className="mx-1 size-2 shrink-0 rounded-full bg-danger" />
      {t('app.silentHosts', { count: silent })}
    </Link>
  );
}

/** System status, preferences and account: the side bar's foot and the phone's "More". */
export function RailFoot({ className }: { className?: string }) {
  const { t } = useTranslation();
  return (
    <div className={clsx('flex flex-col gap-3', className)}>
      <FootGroup title={t('app.groups.system')}>
        <LiveIndicator />
        <HealthBadge />
        <SilentHosts />
      </FootGroup>
      <FootGroup title={t('app.groups.display')}>
        <div className="flex flex-wrap gap-2">
          <LanguageToggle showLabel={false} compact />
          <ThemeToggle showLabel={false} compact />
        </div>
      </FootGroup>
      <AccountLine />
    </div>
  );
}

function FootGroup({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="flex flex-col gap-1">
      <h2 id={id} className="mb-0.5 text-caption font-bold text-rail-faint">
        {title}
      </h2>
      {children}
    </section>
  );
}

/** "Signed in as ana", which opens one's own account, and the sign-out button, on one line. */
export function AccountLine() {
  const { t } = useTranslation();
  const session = useSession();
  const logout = useLogout();
  const flight = useSingleFlight();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const { push } = useToasts();

  function signedOut() {
    void navigate('/login', { replace: true });
    queryClient.clear();
    queryClient.setQueryData(authKeys.session, null);
  }

  if (!session.data) return null;
  return (
    <section aria-label={t('app.groups.account')} className="flex items-center gap-2 text-small">
      <p className="flex min-w-0 flex-1 flex-wrap gap-x-1">
        <span className="text-muted">{t('auth.session.signedInAs')}</span>{' '}
        <Link
          to="/account"
          title={t('auth.session.account')}
          className="max-w-full truncate font-bold text-fg underline decoration-line-strong underline-offset-3 hover:decoration-fg"
        >
          {session.data.username}
        </Link>
      </p>
      <button
        type="button"
        disabled={flight.busy}
        onClick={() =>
          flight.run(() =>
            logout.mutateAsync(undefined, {
              onSuccess: signedOut,
              onError: (error) => {
                // Already signed out on the server (expired session): same outcome.
                if (error instanceof ApiError && error.status === 401) signedOut();
                else push({ tone: 'error', title: t('auth.session.signOutFailed') });
              },
            }),
          )
        }
        className="grid size-8 shrink-0 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:bg-pressed disabled:opacity-60"
      >
        <LogOut aria-hidden="true" strokeWidth={1.8} className="size-4" />
        <span className="sr-only">{t('auth.session.signOut')}</span>
      </button>
    </section>
  );
}
