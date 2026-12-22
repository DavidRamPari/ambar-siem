/**
 * Finds the words of a playbook that are code: field names (`source.ip`), files
 * (`rundll32.exe`), paths, registry keys and identifiers (`authorized_keys`). The panel sets
 * them in the monospaced typeface, as every address and command of the dashboard, so a
 * reader sees what to look for in a log and where a sentence goes on (S50b-05).
 *
 * The text is the repository's own content pack, not log content, and it is only cut into
 * pieces: put back together they are the text, whatever this finds.
 */

const FILE_TYPES =
  'exe|dll|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|lnk|msi|php|jsp|aspx?|py|sh|ya?ml|json|xml|log|conf|config|ini|evtx|dmp|dit|cpl|ocx|scr|chm|iso|vhdx?';
/** The rest of a path: up to a space or a mark of the sentence, which a full stop ends too. */
const PATH_REST = String.raw`(?:[^\s,;:()"“”]*[^\s,;:()"“”.…])?`;

const PATTERNS = [
  // HKLM\SOFTWARE\Microsoft\…
  String.raw`HK(?:LM|CU|CR|U|EY_[A-Z_]+)\\${PATH_REST}`,
  // %TEMP%\file
  String.raw`%[A-Za-z]+(?:\(x86\))?%(?:\\${PATH_REST})?`,
  // C:\Program Files (x86)\…, whose spaces are part of it
  String.raw`[A-Za-z]:\\(?:Program Files(?: \(x86\))?)?${PATH_REST}`,
  // /etc/sudoers.d
  String.raw`\/(?:etc|var|tmp|usr|home|opt|root|bin|sbin|dev|proc|boot|lib|run|srv|mnt)\b${PATH_REST}`,
  // rundll32.exe, web.config
  String.raw`(?!Node\.js)[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*\.(?:${FILE_TYPES})\b`,
  // source.ip, process.command_line, a domain
  String.raw`[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\b`,
  // authorized_keys, process_creation
  String.raw`[a-z0-9]+(?:_[a-z0-9]+)+\b`,
];
const CODE = new RegExp(String.raw`(?<![\w./\\%-])(?:${PATTERNS.join('|')})`, 'g');

export interface TextPiece {
  text: string;
  code: boolean;
}

export function splitCodeWords(text: string): TextPiece[] {
  const pieces: TextPiece[] = [];
  let at = 0;
  for (const match of text.matchAll(CODE)) {
    if (match.index > at) pieces.push({ text: text.slice(at, match.index), code: false });
    pieces.push({ text: match[0], code: true });
    at = match.index + match[0].length;
  }
  if (at < text.length) pieces.push({ text: text.slice(at), code: false });
  return pieces;
}
