/**
 * What the account that is signed in can do (S32). The server decides; here the dashboard
 * leaves out the buttons and pages that it would refuse, so nobody finds out by pressing one.
 */
import type { Role } from '@centinela/shared';
import { Eye } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { PageHeader } from '../../components/ui/PageHeader';
import { useDocumentTitle } from '../../lib/document-title';
import { useCan } from './hooks';

/** `children` only for whoever can use them. */
export function Can({ role, children }: { role: Role; children: ReactNode }) {
  return useCan(role) ? children : null;
}

/** In the place of what a page is for, for an account that cannot do it. */
export function LookOnly({
  role,
  children,
}: {
  role: Exclude<Role, 'viewer'>;
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  return (
    <p className="flex items-start gap-2 text-muted">
      <Eye aria-hidden="true" strokeWidth={1.8} className="mt-0.5 size-4 shrink-0" />
      <span>{children ?? t(`auth.access.needs.${role}`)}</span>
    </p>
  );
}

/** A page for `role`; whoever comes to its address without it is told so, in its place. */
export function OnlyFor({
  role,
  children,
}: {
  role: Exclude<Role, 'viewer'>;
  children: ReactNode;
}) {
  return useCan(role) ? children : <NotForYou role={role} />;
}

function NotForYou({ role }: { role: Exclude<Role, 'viewer'> }) {
  const { t } = useTranslation();
  useDocumentTitle(t('auth.access.pageTitle'));
  return (
    <section>
      <PageHeader title={t('auth.access.pageTitle')} />
      <LookOnly role={role} />
    </section>
  );
}
