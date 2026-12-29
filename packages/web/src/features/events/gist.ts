/**
 * What an event says, in one line, for the lists of events (S50b-02).
 *
 * The raw line begins with what the other columns already show (its time, its host), and a
 * Windows or Sysmon event is a page of JSON or XML, so the first characters of `message` say
 * the same on every row. The gist is the part that tells one event from the next: the text
 * after a syslog line's program (what `sudo` ran, not from which terminal), the request of a
 * web server, the command line of a process, the file, the address or the names a Windows
 * event is about, and of OpenSSH what it said there. The event itself, whole and as it was
 * received, is one click away.
 *
 * Log content is attacker-controlled: this only picks and cuts text, with no regular
 * expression over it, and React renders the result as text.
 */
import type { NormalizedEvent } from '@centinela/shared';

export type GistEvent = Pick<NormalizedEvent, 'message' | 'fields'>;

/** Longer than any column; keeps a 64 KB script block out of the page. */
export const MAX_GIST_LENGTH = 300;
/** A syslog header (time, host, program and pid) ends well before this. */
const MAX_HEADER_LENGTH = 400;

/** Event data worth showing when nothing more specific is known, most telling first. */
const TELLING_FIELDS = [
  'ServiceName',
  'ImagePath',
  'TaskName',
  'ScriptBlockText',
  'ThreatName',
  'NewValue',
  'QueryName',
  'PipeName',
  'TargetObject',
  'ImageLoaded',
  'ShareName',
  'ObjectName',
  'group.name',
  'LogonType',
  'AuthenticationPackageName',
  'WorkstationName',
  'Workload',
  'ObjectId',
  'SubjectUserName',
] as const;
const MAX_TELLING_FIELDS = 3;

function text(event: GistEvent, name: string): string | undefined {
  const value = event.fields[name];
  if (typeof value === 'number') return String(value);
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed === '' || trimmed === '-' ? undefined : trimmed;
}

/** `200 GET /search?q=casaca` */
function request(event: GistEvent): string | undefined {
  const method = text(event, 'http.request.method');
  const url = text(event, 'url.original') ?? text(event, 'url.path');
  if (method === undefined || url === undefined) return undefined;
  const status = text(event, 'http.response.status_code');
  return status === undefined ? `${method} ${url}` : `${status} ${method} ${url}`;
}

/** What a process ran, wrote or reached. */
function processActivity(event: GistEvent): string | undefined {
  const by = text(event, 'process.name');
  const who = by === undefined ? '' : ` (${by})`;
  const file = text(event, 'file.path');
  if (file !== undefined) return `${file}${who}`;
  const address = text(event, 'destination.ip');
  if (address !== undefined) {
    const port = text(event, 'destination.port');
    return `${port === undefined ? address : `${address}:${port}`}${who}`;
  }
  return text(event, 'process.command_line');
}

/** `Failed password for maria from 203.0.113.45 port 50122 ssh2`, in the log of a Windows (S83). */
const saidBySsh = (event: GistEvent): string | undefined =>
  text(event, 'winlog.channel')?.startsWith('OpenSSH/') === true
    ? text(event, 'payload')
    : undefined;

/** A Windows event without any of the above: its number and the names it is about. */
function eventData(event: GistEvent): string | undefined {
  const code = text(event, 'event.code');
  const facts: string[] = [];
  for (const name of TELLING_FIELDS) {
    const value = text(event, name);
    if (value !== undefined) facts.push(`${name}=${value}`);
    if (facts.length === MAX_TELLING_FIELDS) break;
  }
  if (code === undefined && facts.length === 0) return undefined;
  return [...(code === undefined ? [] : [`EventID=${code}`]), ...facts].join(' ');
}

/** The text after `program[pid]: ` or `program: `, found by the names the parser read. */
function afterProgram(event: GistEvent): string | undefined {
  const program = text(event, 'process.name');
  if (program === undefined) return undefined;
  const head = event.message.slice(0, MAX_HEADER_LENGTH);
  const pid = text(event, 'process.pid');
  for (const tag of [...(pid === undefined ? [] : [`${program}[${pid}]: `]), `${program}: `]) {
    const at = head.indexOf(tag);
    if (at < 0) continue;
    const rest = event.message.slice(at + tag.length).trim();
    const command = program === 'sudo' ? rest.indexOf('COMMAND=') : -1;
    if (rest !== '') return command < 0 ? rest : rest.slice(command);
  }
  return undefined;
}

/** Whether the raw line is a document (JSON or XML) rather than a sentence. */
function isDocument(message: string): boolean {
  const first = message.trimStart().charAt(0);
  return first === '{' || first === '<';
}

/**
 * What the box of an alert's event shows: a log line as it was received, and of an event
 * that is a document (JSON or XML, a page long) the part worth reading. The first lines of a
 * Sysmon event are its number, its channel and its time; the command that was run came
 * after them, out of sight.
 */
export function eventExcerpt(event: GistEvent): string {
  return isDocument(event.message) ? eventGist(event) : event.message;
}

/** The gist whole, for the detail of the event: there it begins with what the lists cut (S54). */
export const wholeGist = (event: GistEvent): string =>
  request(event) ??
  (isDocument(event.message)
    ? (processActivity(event) ?? saidBySsh(event) ?? eventData(event))
    : afterProgram(event)) ??
  event.message.trim();

export function eventGist(event: GistEvent): string {
  const gist = wholeGist(event);
  return gist.length > MAX_GIST_LENGTH ? `${gist.slice(0, MAX_GIST_LENGTH)}…` : gist;
}
