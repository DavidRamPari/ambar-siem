/**
 * The menu of direction D (DESIGN.md §5, S50-01): three groups by task. The side bar (from
 * 1024 px), the phone's bottom bar and its "More" page all draw from this table. A page that
 * the role of an account does not open is not in its menu (S32).
 */
import type { Role } from '@centinela/shared';
import {
  Activity,
  Bell,
  BellOff,
  BellRing,
  Cable,
  FileText,
  FileUp,
  FolderOpen,
  Gauge,
  Grid3x3,
  HeartPulse,
  KeyRound,
  LayoutDashboard,
  Menu,
  ScrollText,
  Server,
  ShieldAlert,
  Users,
  Zap,
  type LucideIcon,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useOverviewStats } from '../api/hooks';
import { useCan } from '../features/auth/hooks';
import { seriesQuery } from '../lib/time-range';

export type NavKey =
  | 'overview'
  | 'alerts'
  | 'cases'
  | 'risk'
  | 'reports'
  | 'events'
  | 'attack'
  | 'rules'
  | 'exceptions'
  | 'hosts'
  | 'connectors'
  | 'threats'
  | 'ingest'
  | 'notifications'
  | 'actions'
  | 'accounts'
  | 'security'
  | 'health';

export interface NavItem {
  to: string;
  key: NavKey;
  icon: LucideIcon;
  /** The least role that opens it; without one, any. */
  role?: Exclude<Role, 'viewer'>;
}

export type NavGroupKey = 'watch' | 'investigate' | 'configure';

export interface NavGroup {
  key: NavGroupKey;
  items: readonly NavItem[];
}

export const NAV_GROUPS: readonly NavGroup[] = [
  {
    key: 'watch',
    items: [
      { to: '/', key: 'overview', icon: LayoutDashboard },
      { to: '/alerts', key: 'alerts', icon: Bell },
      { to: '/cases', key: 'cases', icon: FolderOpen },
      { to: '/risk', key: 'risk', icon: Gauge },
      { to: '/reports', key: 'reports', icon: FileText },
    ],
  },
  {
    key: 'investigate',
    items: [
      { to: '/events', key: 'events', icon: Activity },
      { to: '/attack', key: 'attack', icon: Grid3x3 },
      { to: '/rules', key: 'rules', icon: ScrollText },
      { to: '/exceptions', key: 'exceptions', icon: BellOff },
    ],
  },
  {
    key: 'configure',
    items: [
      { to: '/hosts', key: 'hosts', icon: Server },
      { to: '/connectors', key: 'connectors', icon: Cable },
      { to: '/threats', key: 'threats', icon: ShieldAlert },
      { to: '/ingest', key: 'ingest', icon: FileUp, role: 'analyst' },
      { to: '/notifications', key: 'notifications', icon: BellRing },
      { to: '/actions', key: 'actions', icon: Zap },
      { to: '/accounts', key: 'accounts', icon: Users, role: 'admin' },
      { to: '/security', key: 'security', icon: KeyRound, role: 'admin' },
      { to: '/health', key: 'health', icon: HeartPulse },
    ],
  },
];

/** The phone's bottom bar: the two pages of Watch, Events, and More for the rest. */
export const BOTTOM_ITEMS: readonly NavItem[] = [
  { to: '/', key: 'overview', icon: LayoutDashboard },
  { to: '/alerts', key: 'alerts', icon: Bell },
  { to: '/events', key: 'events', icon: Activity },
];
export const MORE_ICON = Menu;

/** Pages reached from "More" on a phone: those not in the bottom bar. */
export const MORE_GROUPS: readonly NavGroup[] = NAV_GROUPS.map((group) => ({
  ...group,
  items: group.items.filter((item) => !BOTTOM_ITEMS.some((bottom) => bottom.key === item.key)),
})).filter((group) => group.items.length > 0);

/** `groups` with only what the account that is signed in opens. */
export function useOwnGroups(groups: readonly NavGroup[]): NavGroup[] {
  const can = { analyst: useCan('analyst'), admin: useCan('admin') };
  return groups
    .map((group) => ({
      ...group,
      items: group.items.filter(({ role }) => role === undefined || can[role]),
    }))
    .filter((group) => group.items.length > 0);
}

/** New alerts in the last 24 hours, the number on Alerts in the menu (the Overview's figure). */
export function useNewAlertCount(): number | undefined {
  // The window slides with the clock, a minute at a time, like the Overview's query key.
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);
  const query = useMemo(() => seriesQuery({ kind: 'preset', preset: '24h' }, now), [now]);
  const stats = useOverviewStats(query);
  return stats.data?.alerts.byStatus.new;
}
