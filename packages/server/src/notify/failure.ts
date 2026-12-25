import type { DeliveryErrorCode } from '@centinela/shared';

/** A message did not go out. It carries a code and a status, never the words of the other side. */
export class DeliveryFailure extends Error {
  constructor(
    readonly code: DeliveryErrorCode,
    /** Of the answer, of HTTP or of SMTP, when there was one. */
    readonly status: number | null = null,
    /** The other side asked to wait this long. */
    readonly retryAfterMs?: number,
  ) {
    super(`the message did not go out: ${code}${status === null ? '' : ` (${status})`}`);
    this.name = 'DeliveryFailure';
  }
}

/** The codes with which Node says that the certificate of the other side is not a good one. */
const CERTIFICATE = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER/;

/** What a broken connection means: that nobody is there, or that it is not who it says. */
export function connectionFailure(err: unknown): DeliveryFailure {
  const codeOf = (value: unknown) =>
    typeof value === 'object' && value !== null && 'code' in value ? String(value.code) : '';
  const code = codeOf(err) || codeOf(err instanceof Error ? err.cause : undefined);
  return new DeliveryFailure(CERTIFICATE.test(code) ? 'certificate' : 'unreachable');
}
