/** TanStack Query hooks for the session, the accounts, keys, ingest tokens and the audit log. */
import { hasRole, type AccountUpdateBody, type Role, type SessionInfo } from '@centinela/shared';
import {
  keepPreviousData,
  queryOptions,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { ApiError, type QueryParams } from '../../api/client';
import { authApi } from './api';
import { reasonOf } from './reasons';

export const authKeys = {
  session: ['auth', 'session'] as const,
  setup: ['auth', 'setup'] as const,
  accounts: ['auth', 'accounts'] as const,
  tokens: ['auth', 'tokens'] as const,
  keys: (whose: 'own' | 'everybody') => ['auth', 'keys', whose] as const,
  audit: (params: QueryParams) => ['auth', 'audit', params] as const,
  records: ['auth', 'records'] as const,
};

/** How often the dashboard checks that its session is still alive (does not extend it). */
export const SESSION_CHECK_MS = 60_000;

/** The signed-in analyst, or `null` when signed out. */
const sessionQuery = queryOptions({
  queryKey: authKeys.session,
  queryFn: async ({ signal }): Promise<SessionInfo | null> => {
    try {
      return await authApi.me(signal);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return null;
      throw err;
    }
  },
});

export function useSession() {
  return useQuery({
    ...sessionQuery,
    refetchInterval: SESSION_CHECK_MS,
    staleTime: SESSION_CHECK_MS,
  });
}

/** Whether whoever is signed in has the role `least` or one that can do more (S32). */
export function useCan(least: Role): boolean {
  // Whoever checks the session every minute is `useSession`; here only what it found is read.
  const { data } = useQuery({ ...sessionQuery, staleTime: Infinity });
  return data ? hasRole(data.role, least) : false;
}

export function useLogin() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.login,
    onSuccess: (session) => {
      queryClient.setQueryData(authKeys.session, session);
    },
  });
}

/** Whether nobody can enter yet (S43): the sign-in page asks it once. */
export function useSetupState() {
  return useQuery({
    queryKey: authKeys.setup,
    queryFn: ({ signal }) => authApi.setupState(signal),
    staleTime: SESSION_CHECK_MS,
  });
}

/** Creates the first administrator, who is signed in at once. */
export function useSetUp() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.setUp,
    onSuccess: (session) => {
      queryClient.setQueryData(authKeys.setup, { needed: false });
      queryClient.setQueryData(authKeys.session, session);
    },
    onError: (error) => {
      // Somebody was first: the page has nothing to do any more.
      if (reasonOf(error) === 'setup-done') {
        queryClient.setQueryData(authKeys.setup, { needed: false });
      }
    },
  });
}

export function useLogout() {
  return useMutation({ mutationFn: authApi.logout });
}

/** Another password: this browser gets a new session. */
export function useChangePassword() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.changePassword,
    onSuccess: async (session) => {
      queryClient.setQueryData(authKeys.session, session);
      await queryClient.invalidateQueries({ queryKey: authKeys.keys('own') });
    },
  });
}

/** The second factor of one's own account. What changes is in the session at once. */
export function useSecondFactor() {
  const queryClient = useQueryClient();
  const now = (recoveryCodes: number) => {
    queryClient.setQueryData(authKeys.session, (session: SessionInfo | null | undefined) =>
      session
        ? {
            ...session,
            secondFactor: recoveryCodes > 0,
            recoveryCodes,
            pending: session.pending === 'second-factor' ? null : session.pending,
          }
        : session,
    );
  };
  return {
    draft: useMutation({ mutationFn: authApi.draftSecondFactor }),
    turnOn: useMutation({
      mutationFn: authApi.turnOnSecondFactor,
      onSuccess: async ({ codes }) => {
        now(codes.length);
        await queryClient.invalidateQueries({ queryKey: authKeys.keys('own') });
      },
    }),
    turnOff: useMutation({ mutationFn: authApi.turnOffSecondFactor, onSuccess: () => now(0) }),
    newCodes: useMutation({
      mutationFn: authApi.newRecoveryCodes,
      onSuccess: ({ codes }) => now(codes.length),
    }),
  };
}

export function useAccounts() {
  return useQuery({
    queryKey: authKeys.accounts,
    queryFn: ({ signal }) => authApi.listAccounts(signal),
  });
}

/** What an administrator does with the accounts of the others. */
export function useAccountChanges() {
  const queryClient = useQueryClient();
  const onSuccess = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: authKeys.accounts }),
      queryClient.invalidateQueries({ queryKey: authKeys.session }),
      queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
    ]);
  return {
    create: useMutation({ mutationFn: authApi.createAccount, onSuccess }),
    update: useMutation({
      mutationFn: ({ id, ...body }: AccountUpdateBody & { id: string }) =>
        authApi.updateAccount(id, body),
      onSuccess,
    }),
    resetPassword: useMutation({ mutationFn: authApi.resetPassword, onSuccess }),
    turnOffSecondFactor: useMutation({ mutationFn: authApi.turnOffSecondFactorOf, onSuccess }),
  };
}

/** The keys of one's own programs, or those of everybody for an administrator (S41). */
export function useKeys(whose: 'own' | 'everybody') {
  return useQuery({
    queryKey: authKeys.keys(whose),
    queryFn: ({ signal }) =>
      whose === 'own' ? authApi.listOwnKeys(signal) : authApi.listKeys(signal),
  });
}

function useInvalidateKeys() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: ['auth', 'keys'] }),
      queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
    ]);
}

export function useCreateKey() {
  const onSuccess = useInvalidateKeys();
  return useMutation({ mutationFn: authApi.createKey, onSuccess });
}

export function useRevokeKey(whose: 'own' | 'everybody') {
  const onSuccess = useInvalidateKeys();
  const mutationFn = whose === 'own' ? authApi.revokeOwnKey : authApi.revokeKey;
  return useMutation({ mutationFn, onSuccess });
}

export function useTokens() {
  return useQuery({
    queryKey: authKeys.tokens,
    queryFn: ({ signal }) => authApi.listTokens(signal),
  });
}

/** Token and audit changes both show up in the audit log. */
function useInvalidateSecurity() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: authKeys.tokens }),
      queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
    ]);
}

export function useCreateToken() {
  const invalidate = useInvalidateSecurity();
  return useMutation({ mutationFn: authApi.createToken, onSuccess: invalidate });
}

export function useRevokeToken() {
  const invalidate = useInvalidateSecurity();
  return useMutation({ mutationFn: authApi.revokeToken, onSuccess: invalidate });
}

export function useAuditLog(params: QueryParams) {
  return useInfiniteQuery({
    queryKey: authKeys.audit(params),
    queryFn: ({ pageParam, signal }) => authApi.listAudit({ ...params, cursor: pageParam }, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (page) => page.nextCursor ?? undefined,
    // A new action filter keeps the last entries on screen while it loads (S7b-17).
    placeholderData: keepPreviousData,
  });
}

/** Whether the audit log is as it was written, as of the last time that the server looked (S41). */
export function useRecordCheck() {
  return useQuery({
    queryKey: authKeys.records,
    queryFn: ({ signal }) => authApi.recordCheck(signal),
  });
}

export function useCheckRecords() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.checkRecords,
    onSuccess: async (check) => {
      queryClient.setQueryData(authKeys.records, check);
      // The entries as they are now, beside what is said of them.
      await queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] });
    },
  });
}

/** Take note of what was found. The audit log has an entry more, and Health a problem less. */
export function useAcceptRecords() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.acceptRecords,
    onSuccess: async (check) => {
      queryClient.setQueryData(authKeys.records, check);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['auth', 'audit'] }),
        queryClient.invalidateQueries({ queryKey: ['status'] }),
      ]);
    },
  });
}
