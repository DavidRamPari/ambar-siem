/** TanStack Query hooks for the session, the accounts, keys, ingest tokens and the audit log. */
import {
  hasRole,
  type AccountUpdateBody,
  type PasskeyDraftBody,
  type Role,
  type SessionInfo,
  type SetupState,
} from '@centinela/shared';
import {
  keepPreviousData,
  queryOptions,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { ApiError, type QueryParams } from '../../api/client';
import { IS_DEMO } from '../../demo/is-demo';
import { leaveFor } from '../../lib/leave';
import { makePasskey, signWithPasskey } from '../../lib/passkeys';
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
  passkeys: ['auth', 'passkeys'] as const,
  provider: ['auth', 'provider'] as const,
  sessions: ['auth', 'sessions'] as const,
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

/** The second step: the code, after the password or after coming back from the provider (S40). */
export function useLoginCode(after: { username: string; password: string } | 'provider') {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (code: string) =>
      after === 'provider'
        ? authApi.finishWithProvider({ code })
        : authApi.login({ ...after, code }),
    onSuccess: (session) => {
      queryClient.setQueryData(authKeys.session, session);
    },
  });
}

/** Signs in with a passkey (S40): the browser asks which one, and for the finger or the PIN. */
export function usePasskeyLogin() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      const { challenge } = await authApi.passkeyChallenge();
      return authApi.loginWithPasskey(await signWithPasskey(challenge));
    },
    onSuccess: (session) => {
      queryClient.setQueryData(authKeys.session, session);
    },
  });
}

/** What the sign-in page asks once: whether nobody can enter yet (S43), and how one can (S40). */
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
  const done = () =>
    queryClient.setQueryData(authKeys.setup, (state: SetupState | undefined) => ({
      passkeys: state?.passkeys ?? false,
      provider: state?.provider ?? null,
      needed: false,
    }));
  return useMutation({
    mutationFn: authApi.setUp,
    onSuccess: (session) => {
      done();
      queryClient.setQueryData(authKeys.session, session);
    },
    onError: (error) => {
      // Somebody was first: the page has nothing to do any more.
      if (reasonOf(error) === 'setup-done') done();
    },
  });
}

export function useLogout() {
  return useMutation({ mutationFn: authApi.logout });
}

/** What else opens one's own account, once something ended all of it (S40, S41). */
function useInvalidateDoors() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all(
      [authKeys.keys('own'), authKeys.passkeys, authKeys.provider, authKeys.sessions].map(
        (queryKey) => queryClient.invalidateQueries({ queryKey }),
      ),
    );
}

/** Another password: this browser gets a new session. */
export function useChangePassword() {
  const queryClient = useQueryClient();
  const invalidate = useInvalidateDoors();
  return useMutation({
    mutationFn: authApi.changePassword,
    onSuccess: async (session) => {
      queryClient.setQueryData(authKeys.session, session);
      await invalidate();
    },
  });
}

/** One's own passkeys (S40). */
export function usePasskeys() {
  return useQuery({
    queryKey: authKeys.passkeys,
    queryFn: ({ signal }) => authApi.listPasskeys(signal),
  });
}

export function useAddPasskey() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({ name, ...confirm }: PasskeyDraftBody & { name: string }) => {
      const draft = await authApi.draftPasskey(confirm);
      return authApi.createPasskey(await (IS_DEMO ? invented(name) : makePasskey(draft, name)));
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: authKeys.passkeys }),
  });
}

/** In the demo on the web nothing is made in the device of whoever visits it. */
const invented = (name: string) => ({
  name,
  credentialId: 'demo',
  clientData: 'demo',
  authenticatorData: 'demo',
  publicKey: 'demo',
  algorithm: -7 as const,
});

export function useRemovePasskey() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.removePasskey,
    // Also when it was not there any more.
    onSettled: () => queryClient.invalidateQueries({ queryKey: authKeys.passkeys }),
  });
}

/** With which account of the provider one's own opens (S40). */
export function useOwnProvider() {
  return useQuery({
    queryKey: authKeys.provider,
    queryFn: ({ signal }) => authApi.ownProvider(signal),
  });
}

/** Asks where to go, and leaves for there. */
export function useLinkProvider() {
  return useMutation({
    mutationFn: authApi.linkProvider,
    onSuccess: ({ url }) => leaveFor(url),
  });
}

export function useUnlinkProvider() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.unlinkProvider,
    onSettled: () => queryClient.invalidateQueries({ queryKey: authKeys.provider }),
  });
}

/** Where one's own account is open (S40). */
export function useOwnSessions() {
  return useQuery({
    queryKey: authKeys.sessions,
    queryFn: ({ signal }) => authApi.listOwnSessions(signal),
  });
}

export function useEndSession() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.endSession,
    onSettled: () => queryClient.invalidateQueries({ queryKey: authKeys.sessions }),
  });
}

export function useEndOtherSessions() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: authApi.endOtherSessions,
    onSettled: () => queryClient.invalidateQueries({ queryKey: authKeys.sessions }),
  });
}

/** The second factor of one's own account. What changes is in the session at once. */
export function useSecondFactor() {
  const queryClient = useQueryClient();
  const invalidate = useInvalidateDoors();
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
        await invalidate();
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

export function useTokens({
  enabled = true,
  every = false,
}: { enabled?: boolean; every?: number | false } = {}) {
  return useQuery({
    queryKey: authKeys.tokens,
    queryFn: ({ signal }) => authApi.listTokens(signal),
    enabled,
    refetchInterval: every,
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
