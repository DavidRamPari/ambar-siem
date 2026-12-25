import type { RequestHandler } from 'express';
import type { IngestCredential } from '../auth/ingest-tokens.js';
import { requireBearer } from '../security/bearer.js';
import type { WindowCounter } from '../security/rate-limit.js';

export { TOO_MANY_FAILURES } from '../security/bearer.js';
export { safeEqual as tokensEqual } from '../security/compare.js';

/** The credential `requireBearerToken` found, for the handlers after it. */
export function credentialOf(locals: Record<string, unknown>): IngestCredential | undefined {
  return locals.ingestCredential as IngestCredential | undefined;
}

/**
 * The token of whoever sends (`requireBearer`). `verify` decides (S6: the `INGEST_TOKEN`
 * variable or an active token from the dashboard) and answers the credential, which later
 * handlers read with `credentialOf`.
 */
export function requireBearerToken(
  verify: (token: string) => Promise<IngestCredential | null>,
  failures: WindowCounter,
): RequestHandler {
  return requireBearer({
    realm: 'centinela-ingest',
    verify,
    failures,
    accept: (res, credential) => {
      res.locals.ingestCredential = credential;
    },
  });
}
