/** Sign-in, accounts (S32), ingest tokens and the audit log (S6) over the typed client. */
import {
  accountListSchema,
  accountSchema,
  accountWithPasswordSchema,
  apiKeyCreatedSchema,
  apiKeyListSchema,
  apiKeySchema,
  auditPageSchema,
  ingestTokenCreatedSchema,
  ingestTokenListSchema,
  ingestTokenSchema,
  ownProviderSchema,
  ownSessionListSchema,
  passkeyChallengeSchema,
  passkeyDraftSchema,
  passkeyListSchema,
  passkeySchema,
  providerLinkSchema,
  recordCheckSchema,
  recoveryCodesSchema,
  secondFactorDraftSchema,
  sessionInfoSchema,
  sessionsEndedSchema,
  setupStateSchema,
  type AccountCreateBody,
  type AccountUpdateBody,
  type ApiKeyCreateBody,
  type ConfirmBody,
  type IngestTokenCreateBody,
  type LoginBody,
  type PasskeyCreateBody,
  type PasskeyDraftBody,
  type PasskeyLoginBody,
  type PasswordBody,
  type ProviderCodeBody,
  type ProviderLinkBody,
  type RecordAcceptBody,
  type SecondFactorOffBody,
  type SecondFactorOnBody,
  type SetupBody,
} from '@centinela/shared';
import { z } from 'zod';
import { API_BASE, apiRequest, type QueryParams } from '../../api/client';

const enc = encodeURIComponent;

/** The page of the API that sends the browser to the provider, and then to `next` (S40). */
export const providerPath = (next: string): string =>
  `${API_BASE}/auth/login/provider?${new URLSearchParams({ next }).toString()}`;

export const authApi = {
  /** `null` when signed out (a `401` here is an answer, not an error). */
  me: (signal?: AbortSignal) =>
    apiRequest('/auth/me', sessionInfoSchema, { signal, notifyUnauthorized: false }),
  login: (body: LoginBody) =>
    apiRequest('/auth/login', sessionInfoSchema, {
      method: 'POST',
      json: body,
      notifyUnauthorized: false,
    }),
  /** What a passkey has to sign, and then what it signed. */
  passkeyChallenge: () =>
    apiRequest('/auth/login/passkey/challenge', passkeyChallengeSchema, {
      method: 'POST',
      notifyUnauthorized: false,
    }),
  loginWithPasskey: (body: PasskeyLoginBody) =>
    apiRequest('/auth/login/passkey', sessionInfoSchema, {
      method: 'POST',
      json: body,
      notifyUnauthorized: false,
    }),
  /** The code of whoever came back from the provider of the organization. */
  finishWithProvider: (body: ProviderCodeBody) =>
    apiRequest('/auth/login/provider/code', sessionInfoSchema, {
      method: 'POST',
      json: body,
      notifyUnauthorized: false,
    }),
  setupState: (signal?: AbortSignal) => apiRequest('/auth/setup', setupStateSchema, { signal }),
  /** The first administrator, signed in. */
  setUp: (body: SetupBody) =>
    apiRequest('/auth/setup', sessionInfoSchema, {
      method: 'POST',
      json: body,
      notifyUnauthorized: false,
    }),
  logout: () =>
    apiRequest('/auth/logout', z.undefined(), { method: 'POST', notifyUnauthorized: false }),
  changePassword: (body: PasswordBody) =>
    apiRequest('/auth/password', sessionInfoSchema, { method: 'POST', json: body }),
  draftSecondFactor: (body: ConfirmBody) =>
    apiRequest('/auth/second-factor/draft', secondFactorDraftSchema, {
      method: 'POST',
      json: body,
    }),
  turnOnSecondFactor: (body: SecondFactorOnBody) =>
    apiRequest('/auth/second-factor', recoveryCodesSchema, { method: 'POST', json: body }),
  turnOffSecondFactor: (body: SecondFactorOffBody) =>
    apiRequest('/auth/second-factor/off', z.undefined(), { method: 'POST', json: body }),
  newRecoveryCodes: (body: ConfirmBody) =>
    apiRequest('/auth/recovery-codes', recoveryCodesSchema, { method: 'POST', json: body }),
  listPasskeys: (signal?: AbortSignal) =>
    apiRequest('/auth/passkeys', passkeyListSchema, { signal }),
  draftPasskey: (body: PasskeyDraftBody) =>
    apiRequest('/auth/passkeys/draft', passkeyDraftSchema, { method: 'POST', json: body }),
  createPasskey: (body: PasskeyCreateBody) =>
    apiRequest('/auth/passkeys', passkeySchema, { method: 'POST', json: body }),
  removePasskey: (id: string) =>
    apiRequest(`/auth/passkeys/${enc(id)}`, z.undefined(), { method: 'DELETE' }),
  ownProvider: (signal?: AbortSignal) =>
    apiRequest('/auth/provider', ownProviderSchema, { signal }),
  linkProvider: (body: ProviderLinkBody) =>
    apiRequest('/auth/provider/link', providerLinkSchema, { method: 'POST', json: body }),
  unlinkProvider: () => apiRequest('/auth/provider', z.undefined(), { method: 'DELETE' }),
  listOwnSessions: (signal?: AbortSignal) =>
    apiRequest('/auth/sessions', ownSessionListSchema, { signal }),
  endSession: (id: string) =>
    apiRequest(`/auth/sessions/${enc(id)}/end`, z.undefined(), { method: 'POST' }),
  endOtherSessions: () =>
    apiRequest('/auth/sessions/end-others', sessionsEndedSchema, { method: 'POST' }),
  listOwnKeys: (signal?: AbortSignal) => apiRequest('/auth/keys', apiKeyListSchema, { signal }),
  createKey: (body: ApiKeyCreateBody) =>
    apiRequest('/auth/keys', apiKeyCreatedSchema, { method: 'POST', json: body }),
  revokeOwnKey: (id: string) =>
    apiRequest(`/auth/keys/${enc(id)}/revoke`, apiKeySchema, { method: 'POST' }),
  listKeys: (signal?: AbortSignal) => apiRequest('/keys', apiKeyListSchema, { signal }),
  revokeKey: (id: string) =>
    apiRequest(`/keys/${enc(id)}/revoke`, apiKeySchema, { method: 'POST' }),
  listAccounts: (signal?: AbortSignal) => apiRequest('/accounts', accountListSchema, { signal }),
  createAccount: (body: AccountCreateBody) =>
    apiRequest('/accounts', accountWithPasswordSchema, { method: 'POST', json: body }),
  updateAccount: (id: string, body: AccountUpdateBody) =>
    apiRequest(`/accounts/${enc(id)}`, accountSchema, { method: 'PATCH', json: body }),
  resetPassword: (id: string) =>
    apiRequest(`/accounts/${enc(id)}/password`, accountWithPasswordSchema, { method: 'POST' }),
  turnOffSecondFactorOf: (id: string) =>
    apiRequest(`/accounts/${enc(id)}/second-factor/off`, accountSchema, { method: 'POST' }),
  listTokens: (signal?: AbortSignal) => apiRequest('/tokens', ingestTokenListSchema, { signal }),
  createToken: (body: IngestTokenCreateBody) =>
    apiRequest('/tokens', ingestTokenCreatedSchema, { method: 'POST', json: body }),
  revokeToken: (id: string) =>
    apiRequest(`/tokens/${enc(id)}/revoke`, ingestTokenSchema, { method: 'POST' }),
  listAudit: (params?: QueryParams, signal?: AbortSignal) =>
    apiRequest('/audit', auditPageSchema, { params, signal }),
  recordCheck: (signal?: AbortSignal) => apiRequest('/audit/check', recordCheckSchema, { signal }),
  checkRecords: () => apiRequest('/audit/check', recordCheckSchema, { method: 'POST' }),
  acceptRecords: (body: RecordAcceptBody) =>
    apiRequest('/audit/accept', recordCheckSchema, { method: 'POST', json: body }),
};
