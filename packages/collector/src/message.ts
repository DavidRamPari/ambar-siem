/**
 * What the collector accepts as one syslog message: UTF-8 text that starts with a priority
 * (`<0>` to `<191>`), as RFC 5424 and RFC 3164 both require. Invalid UTF-8 becomes U+FFFD;
 * the server sanitizes the rest. Anything else (binary noise, a TLS handshake sent to a
 * plain port, a stray line) is dropped and counted, never forwarded.
 *
 * From an address that is one device any line of text is a message (S66): some of them write no
 * priority, and RFC 3164 (4.3.3) tells whoever receives one to take it all the same. A MikroTik
 * sends its log like that.
 */

const PRIORITY = /^<(\d{1,3})>/;
const TAB = 0x09;
const LF = 0x0a;
const ESC = 0x1b;
/** A handshake is full of control characters, and a line of a log has none but these. */
const isBinary = (text: string) =>
  [...text].some((char) => {
    const code = char.charCodeAt(0);
    return code < 0x20 && code !== TAB && code !== LF && code !== ESC;
  });
const decoder = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

/** The message as text, or undefined when it is not syslog. */
export function readMessage(bytes: Uint8Array, anyText = false): string | undefined {
  const text = decoder.decode(bytes);
  let end = text.length;
  while (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code !== 0x0a && code !== 0x0d && code !== 0x00) break;
    end -= 1;
  }
  const message = end === text.length ? text : text.slice(0, end);
  const pri = PRIORITY.exec(message);
  if (pri !== null) return Number(pri[1]) <= 191 ? message : undefined;
  return anyText && message.trim() !== '' && !isBinary(message) ? message : undefined;
}
