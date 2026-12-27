/**
 * When the certificate ends that browsers and hosts see (S58, ARCHITECTURE §7.7). It is the one of
 * the proxy in front of the server, which renews by itself the ones that it can. One that the
 * organization gave ends on its day, and from then on every host stops sending.
 */
import { isIP } from 'node:net';
import { connect } from 'node:tls';

export interface CertificateDates {
  from: Date;
  to: Date;
}

export interface CertificatePlace {
  /** Who has it, as somebody on the network of the server gets to it. */
  host: string;
  port: number;
  /** The name that people write to open the dashboard: a proxy can have one for each. */
  name: string;
}

const TIMEOUT_MS = 5_000;
const DAY_MS = 24 * 60 * 60_000;

/**
 * The dates of the certificate that somebody shows, or null when they show none. Whether it is
 * good is for whoever sends something: here nothing is sent, and a wrong one has dates too.
 */
export function readCertificate(
  { host, port, name }: CertificatePlace,
  timeoutMs = TIMEOUT_MS,
): Promise<CertificateDates | null> {
  return new Promise((resolve) => {
    const socket = connect({
      host,
      port,
      // An address is not a name that can be asked for (RFC 6066).
      ...(isIP(name) === 0 ? { servername: name } : {}),
      rejectUnauthorized: false,
    });
    const end = (dates: CertificateDates | null) => {
      socket.destroy();
      resolve(dates);
    };
    socket.setTimeout(timeoutMs, () => end(null));
    socket.once('error', () => end(null));
    socket.once('close', () => end(null));
    socket.once('secureConnect', () => {
      const { valid_from: from, valid_to: to } = socket.getPeerCertificate();
      const dates = { from: new Date(from), to: new Date(to) };
      end(Number.isNaN(dates.from.getTime() + dates.to.getTime()) ? null : dates);
    });
  });
}

/**
 * Whether it ends soon. What renews by itself does so with a third of its time left, be it ninety
 * days or twelve hours: with less than a sixth, nobody did it. Of a year, three weeks are enough.
 */
export function endsSoon({ from, to }: CertificateDates, now: Date): boolean {
  const whole = to.getTime() - from.getTime();
  return to.getTime() - now.getTime() < Math.min(whole / 6, 21 * DAY_MS);
}
