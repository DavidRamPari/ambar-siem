/**
 * Signing in with the provider of the organization, such as Google or Microsoft (S40,
 * ARCHITECTURE §12.4), and connecting one's own account with it.
 */
import { z } from 'zod';
import { confirmBodySchema, loginBodySchema } from './auth.js';
import { utcTimestampSchema } from './events.js';

export const MAX_PROVIDER_NAME_LENGTH = 40;

/**
 * Why whoever came back from the provider did not get what they went for, in `problem` of the
 * address of the page where they are left: they said no there; what it answered was not good; it
 * took too long, or was begun in another browser; no account here is connected with theirs;
 * another one is; or this client has to wait.
 */
export const PROVIDER_PROBLEMS = [
  'cancelled',
  'failed',
  'late',
  'unlinked',
  'taken',
  'wait',
] as const;
export const providerProblemSchema = z.enum(PROVIDER_PROBLEMS);
export type ProviderProblem = z.infer<typeof providerProblemSchema>;

/** `GET /api/auth/login/provider`: a page of the dashboard to go to afterwards. */
export const providerBeginQuerySchema = z.object({ next: z.string().optional() });
/** What a provider of OpenID Connect adds to the address where it sends the browser back. */
export const providerReturnQuerySchema = z.object({
  state: z.string().optional(),
  code: z.string().optional(),
  error: z.string().optional(),
});

/** `GET /api/auth/provider`: null where there is none in the configuration. */
export const ownProviderSchema = z.object({
  provider: z
    .object({
      name: z.string().min(1).max(MAX_PROVIDER_NAME_LENGTH),
      /** The account there with which one's own opens. */
      linked: z
        .object({
          shownAs: z.string(),
          since: utcTimestampSchema,
          lastUsedAt: utcTimestampSchema.nullable(),
        })
        .nullable(),
    })
    .nullable(),
});
export type OwnProvider = z.infer<typeof ownProviderSchema>;

/** `POST /api/auth/provider/link`: a browser that somebody left open is not enough. */
export const providerLinkBodySchema = confirmBodySchema.extend({
  code: loginBodySchema.shape.code,
});
export type ProviderLinkBody = z.infer<typeof providerLinkBodySchema>;

/** Where the browser goes to say which account it is there. */
export const providerLinkSchema = z.object({ url: z.url({ protocol: /^https?$/ }) });
export type ProviderLink = z.infer<typeof providerLinkSchema>;

/** `POST /api/auth/login/provider/code`, for an account with the second factor. */
export const providerCodeBodySchema = z.strictObject({
  code: loginBodySchema.shape.code.unwrap(),
});
export type ProviderCodeBody = z.infer<typeof providerCodeBodySchema>;
