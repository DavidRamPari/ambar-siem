import { Suspense } from 'react';
import type { RouteObject } from 'react-router';
import { LoadingState } from '../components/ui/States';
import { OnlyFor } from '../features/auth/access';
import { RequireAuth } from '../features/auth/RequireAuth';
import { NotFoundPage } from '../pages/NotFoundPage';
import { Layout } from './Layout';
import {
  AccountPage,
  AccountsPage,
  ActionsPage,
  AlertDetailPage,
  AlertsPage,
  AttackPage,
  CasePage,
  CaseReportPage,
  CasesPage,
  ConnectorsPage,
  EditRulePage,
  EntitiesPage,
  EntityPage,
  EventsPage,
  ExceptionsPage,
  HealthPage,
  HostsPage,
  IngestPage,
  LoginPage,
  MorePage,
  NewRulePage,
  NotificationsPage,
  OverviewPage,
  RuleDetailPage,
  RulesPage,
  SecurityPage,
  SetupPage,
  ThreatListsPage,
  WeekReportPage,
} from './lazy-pages';
import { PageError } from './PageError';

/** For what has no frame around it: the pages to come in, and the frame itself. */
const withoutFrame = (
  <main className="mx-auto w-full max-w-3xl px-5 py-12">
    <PageError />
  </main>
);

/**
 * Route table shared by the browser router and the memory router used in tests. The sign-in
 * page and the one of the first account (S43) are public; every other page is behind the
 * session gate (S6), and some are only for a role that can use them (S32). A page that breaks is replaced by `PageError` and the frame
 * around it stays.
 */
export const routes: RouteObject[] = [
  {
    path: '/login',
    element: (
      <Suspense fallback={<LoadingState />}>
        <LoginPage />
      </Suspense>
    ),
    errorElement: withoutFrame,
  },
  {
    path: '/setup',
    element: (
      <Suspense fallback={<LoadingState />}>
        <SetupPage />
      </Suspense>
    ),
    errorElement: withoutFrame,
  },
  {
    path: '/',
    element: (
      <RequireAuth>
        <Layout />
      </RequireAuth>
    ),
    errorElement: withoutFrame,
    children: [
      {
        errorElement: <PageError />,
        children: [
          { index: true, element: <OverviewPage /> },
          { path: 'alerts', element: <AlertsPage /> },
          { path: 'alerts/:id', element: <AlertDetailPage /> },
          { path: 'cases', element: <CasesPage /> },
          { path: 'cases/:id', element: <CasePage /> },
          { path: 'cases/:id/report', element: <CaseReportPage /> },
          { path: 'risk', element: <EntitiesPage /> },
          { path: 'risk/:kind/:name', element: <EntityPage /> },
          { path: 'reports', element: <WeekReportPage /> },
          { path: 'events', element: <EventsPage /> },
          { path: 'attack', element: <AttackPage /> },
          { path: 'rules', element: <RulesPage /> },
          {
            path: 'rules/new',
            element: (
              <OnlyFor role="analyst">
                <NewRulePage />
              </OnlyFor>
            ),
          },
          { path: 'rules/:id', element: <RuleDetailPage /> },
          {
            path: 'rules/:id/edit',
            element: (
              <OnlyFor role="analyst">
                <EditRulePage />
              </OnlyFor>
            ),
          },
          { path: 'exceptions', element: <ExceptionsPage /> },
          {
            path: 'ingest',
            element: (
              <OnlyFor role="analyst">
                <IngestPage />
              </OnlyFor>
            ),
          },
          { path: 'hosts', element: <HostsPage /> },
          { path: 'connectors', element: <ConnectorsPage /> },
          { path: 'threats', element: <ThreatListsPage /> },
          { path: 'notifications', element: <NotificationsPage /> },
          { path: 'actions', element: <ActionsPage /> },
          { path: 'health', element: <HealthPage /> },
          { path: 'account', element: <AccountPage /> },
          {
            path: 'accounts',
            element: (
              <OnlyFor role="admin">
                <AccountsPage />
              </OnlyFor>
            ),
          },
          {
            path: 'security',
            element: (
              <OnlyFor role="admin">
                <SecurityPage />
              </OnlyFor>
            ),
          },
          { path: 'more', element: <MorePage /> },
          { path: '*', element: <NotFoundPage /> },
        ],
      },
    ],
  },
];
