/**
 * Gate for every dashboard route: shows the page only with a live session, otherwise sends
 * the analyst to the sign-in page with `?next=` pointing back here. Any `401` from the API
 * (the session expired or was signed out elsewhere) clears the cached data and redirects, and a
 * `403` asks again what the account can do, which an administrator may have changed. An account
 * that has something to do before anything else (S32) does it here, and then the page that it
 * asked for opens.
 */
import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useState, type ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router';
import { onForbidden, onUnauthorized } from '../../api/client';
import { ErrorState, LoadingState } from '../../components/ui/States';
import { FirstThing } from './FirstThing';
import { authKeys, useSession } from './hooks';
import { loginPath } from './next-path';

export function RequireAuth({ children }: { children: ReactNode }) {
  const session = useSession();
  const location = useLocation();
  const queryClient = useQueryClient();
  const pending = (session.data?.pending ?? null) !== null;
  // It stays until whoever is there says that it is done, not until the session does.
  const [first, setFirst] = useState(false);
  if (pending && !first) setFirst(true);

  useEffect(
    () =>
      onUnauthorized(() => {
        // Drop everything fetched with the old session, then let the gate redirect.
        queryClient.removeQueries({ predicate: (query) => query.queryKey[0] !== 'auth' });
        queryClient.setQueryData(authKeys.session, null);
      }),
    [queryClient],
  );
  useEffect(
    () => onForbidden(() => void queryClient.invalidateQueries({ queryKey: authKeys.session })),
    [queryClient],
  );

  if (session.isPending) return <LoadingState />;
  if (session.isError) {
    return (
      <main className="p-6">
        <ErrorState error={session.error} onRetry={() => void session.refetch()} />
      </main>
    );
  }
  if (session.data === null) {
    return <Navigate to={loginPath(`${location.pathname}${location.search}`)} replace />;
  }
  if (first) return <FirstThing session={session.data} onDone={() => setFirst(false)} />;
  return children;
}
