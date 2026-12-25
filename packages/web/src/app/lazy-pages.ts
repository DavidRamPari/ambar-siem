import { lazy, type ComponentType } from 'react';
import { loadPage } from './page-files';

const page = (load: () => Promise<{ default: ComponentType }>) => lazy(() => loadPage(load));

// Every page is its own chunk (PLAN S3: no chunk above 500 kB).
export const OverviewPage = page(() => import('../pages/OverviewPage'));
export const AlertsPage = page(() => import('../pages/AlertsPage'));
export const AlertDetailPage = page(() => import('../pages/AlertDetailPage'));
export const EntitiesPage = page(() => import('../features/entities/EntitiesPage'));
export const EntityPage = page(() => import('../features/entities/EntityPage'));
export const EventsPage = page(() => import('../pages/EventsPage'));
export const AttackPage = page(() => import('../pages/AttackPage'));
export const RulesPage = page(() => import('../pages/RulesPage'));
export const RuleDetailPage = page(() => import('../pages/RuleDetailPage'));
const editor = () => import('../features/rules/editor/RuleEditorPage');
export const NewRulePage = page(() => editor().then((file) => ({ default: file.NewRulePage })));
export const EditRulePage = page(() => editor().then((file) => ({ default: file.EditRulePage })));
export const IngestPage = page(() => import('../pages/IngestPage'));
export const HealthPage = page(() => import('../features/health/HealthPage'));
export const HostsPage = page(() => import('../features/hosts/HostsPage'));
export const ConnectorsPage = page(() => import('../features/connectors/ConnectorsPage'));
export const ExceptionsPage = page(() => import('../features/exceptions/ExceptionsPage'));
export const ThreatListsPage = page(() => import('../features/threats/ThreatListsPage'));
export const NotificationsPage = page(() => import('../features/notifications/NotificationsPage'));
export const ActionsPage = page(() => import('../features/response/ActionsPage'));
export const LoginPage = page(() => import('../features/auth/LoginPage'));
export const SetupPage = page(() => import('../features/auth/SetupPage'));
export const AccountPage = page(() => import('../features/auth/AccountPage'));
export const CasePage = page(() => import('../features/cases/CasePage'));
export const CasesPage = page(() => import('../features/cases/CasesPage'));
export const CaseReportPage = page(() => import('../features/reports/CaseReportPage'));
export const WeekReportPage = page(() => import('../features/reports/WeekReportPage'));
export const AccountsPage = page(() => import('../features/auth/AccountsPage'));
export const SecurityPage = page(() => import('../features/auth/SecurityPage'));
export const MorePage = page(() => import('./MorePage'));
