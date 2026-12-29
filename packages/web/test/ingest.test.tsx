import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import type { IngestSummary } from '@centinela/shared';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { HttpResponse, http } from 'msw';
import { describe, expect, it } from 'vitest';
import { MAX_PIECE } from '../src/features/ingest/pieces';
import { UPLOAD_HISTORY_KEY } from '../src/features/ingest/upload-history';
import { renderApp } from './render';
import { server } from './setup';
import { phoneWindow } from './viewport';

const AUTH_LOG = [
  '2026-10-25T14:03:12.123456-05:00 bastion-01 sshd[1234]: Failed password for root from 203.0.113.45 port 51234 ssh2',
  '2026-10-25T14:03:14.123456-05:00 bastion-01 sshd[1234]: Failed password for root from 203.0.113.45 port 51236 ssh2',
  'not a log line',
  '',
].join('\n');
const ACCESS_LOG =
  '203.0.113.9 - - [27/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "curl/8.5"\n';

const TAKEN: IngestSummary = {
  accepted: 2,
  rejected: 0,
  rejections: [],
  alertsCreated: 0,
  alertsUpdated: 0,
  durationMs: 1,
  pending: 0,
  late: 0,
  period: { from: '2026-12-20T06:25:01.000Z', to: '2026-12-20T18:00:00.000Z' },
};

interface Request {
  query: URLSearchParams;
  body: string;
  type: string | null;
}

/** The requests that upload, as they arrive; each is answered with the next of `answers`. */
function takeUploads(...answers: Array<() => Response | Promise<Response>>): Request[] {
  const sent: Request[] = [];
  server.use(
    http.post('/api/ingest/upload', async ({ request }) => {
      sent.push({
        query: new URL(request.url).searchParams,
        body: await request.text(),
        type: request.headers.get('content-type'),
      });
      return (answers[sent.length - 1] ?? (() => HttpResponse.json(TAKEN)))();
    }),
  );
  return sent;
}

const choose = async (...files: File[]) =>
  userEvent.upload(await screen.findByLabelText('Log files'), files);
const files = () => screen.getByRole('list', { name: 'Files to upload' });
const rowOf = (name: string) => within(files()).getByText(name).closest('li') as HTMLElement;
const typeOf = (name: string) => screen.findByLabelText(`Which log ${name} is`);
const press = (name: string | RegExp) => userEvent.click(screen.getByRole('button', { name }));
const result = async () =>
  (await screen.findByText(/Upload processed|files processed|What was uploaded so far/)).closest(
    '[role="status"]',
  ) as HTMLElement;

describe('ingest page', () => {
  it('says which log a file is, uploads it and shows what came out of it', async () => {
    const sent: Request[] = [];
    server.events.on('request:start', ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname !== '/api/ingest/upload') return;
      void request
        .clone()
        .text()
        .then((body) =>
          sent.push({ query: url.searchParams, body, type: request.headers.get('content-type') }),
        );
    });
    renderApp({ path: '/ingest', language: 'en' });
    await choose(new File([AUTH_LOG], 'auth.log'));
    expect(await typeOf('auth.log')).toHaveValue('linux_auth');
    await userEvent.clear(screen.getByLabelText('Time zone'));
    await userEvent.type(screen.getByLabelText('Time zone'), 'America/Lima');
    // Each of its lines says its machine, so there is no name to write.
    expect(screen.getByLabelText('Host')).not.toBeRequired();
    await press('Upload one file');

    const box = await result();
    expect(within(box).getByText('Accepted: 2')).toBeInTheDocument();
    expect(within(box).getByText('Rejected: 1')).toBeInTheDocument();
    expect(within(box).getByText('First rejected lines of auth.log')).toBeInTheDocument();
    expect(within(box).getByText('Line 3:').closest('li')).toHaveTextContent(
      /It is not a line of syslog$/,
    );
    expect(box).toHaveTextContent(/They are from .+ to .+\. No rule matched these lines\./);
    expect(within(box).getByRole('link', { name: 'See the events' })).toHaveAttribute(
      'href',
      '/events?from=2026-10-25T19%3A03%3A12.123Z&to=2026-10-25T19%3A03%3A14.123Z&source=linux_auth',
    );
    expect(within(box).queryByRole('link', { name: /alerts/ })).not.toBeInTheDocument();
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]?.query.toString()).toBe('source=linux_auth&host=unknown&tz=America%2FLima');
    expect(sent[0]?.type).toContain('text/plain');
    expect(sent[0]?.body).toBe(AUTH_LOG);
    expect(rowOf('auth.log')).toHaveTextContent('2 lines');

    const history = screen
      .getByRole('heading', { name: 'Last uploads (this browser)' })
      .closest('section') as HTMLElement;
    expect(within(history).getByText('auth.log')).toBeInTheDocument();
    expect(within(history).getByText('Each line says it')).toBeInTheDocument();
    expect(JSON.parse(window.localStorage.getItem(UPLOAD_HISTORY_KEY) ?? '[]')).toHaveLength(1);
  });

  it('sends the oldest file first, and adds up what comes of all of them (S72)', async () => {
    const day = (n: number) =>
      new File(
        [`2026-12-${String(n)}T06:25:01Z web-01 sshd[1]: Connection closed\n`],
        `auth.log.${String(27 - n)}`,
      );
    const sent = takeUploads(
      () => HttpResponse.json(TAKEN),
      () =>
        HttpResponse.json({
          ...TAKEN,
          accepted: 40_000,
          alertsCreated: 3,
          alertsUpdated: 1,
          period: { from: '2026-12-21T00:00:00.000Z', to: '2026-12-27T18:00:00.000Z' },
        }),
    );
    renderApp({ path: '/ingest', language: 'en' });
    await choose(day(26), day(20));
    await screen.findByRole('button', { name: 'Upload 2 files' });
    await press('Upload 2 files');
    const box = await result();
    expect(box).toHaveTextContent('2 files processed');
    expect(sent.map(({ body }) => body.slice(0, 10))).toEqual(['2026-12-20', '2026-12-26']);
    expect(box).toHaveTextContent('Accepted: 40,002');
    expect(box).toHaveTextContent('New alerts: 3');
    expect(box).not.toHaveTextContent('No rule matched');
    expect(
      within(box).getByRole('link', { name: 'See the alerts of those dates' }),
    ).toHaveAttribute(
      'href',
      '/alerts?from=2026-12-20T06%3A25%3A01.000Z&to=2026-12-27T18%3A00%3A00.000Z',
    );
    // The next ones begin a list of their own.
    await choose(new File([ACCESS_LOG], 'access.log'));
    expect(within(files()).getAllByRole('listitem')).toHaveLength(1);
    expect(screen.queryByText('2 files processed')).not.toBeInTheDocument();
  });

  it('fits a hundred files, and puts first what nobody recognized (S73)', async () => {
    const day = (n: number) => `2026-12-${String(n)}T06:25:01Z web-01 sshd[1]: Connection closed\n`;
    const sent = takeUploads();
    renderApp({ path: '/ingest', language: 'en' });
    const one = (n: number) => new File([day(n)], `auth.log.${String(n)}`);
    await choose(...Array.from({ length: 7 }, (_, n) => one(20 - n)));
    expect(await screen.findByText('7 files, 385 B.')).toBeInTheDocument();
    // What does not scroll takes no turn of the keyboard.
    expect(files()).not.toHaveAttribute('tabindex');
    const skip = () => screen.queryByRole('link', { name: 'Skip the list of files' });
    expect(skip()).not.toBeInTheDocument();
    await choose(new File(['a b c\n'], 'x.log', { lastModified: Date.parse('2026-12-16') }));
    await typeOf('x.log');
    expect(screen.getByText('8 files, 391 B.')).toHaveTextContent(
      'One is not recognized: it is at the beginning.',
    );
    expect(files()).toHaveAttribute('tabindex', '0');
    // Two presses of Tab for each file are many, and the button is after all of them (S81).
    const after = document.getElementById(skip()?.getAttribute('href')?.slice(1) ?? '');
    expect(after).toContainElement(screen.getByLabelText('Host'));
    expect(after).toHaveAttribute('tabindex', '-1');
    const names = () =>
      within(files())
        .getAllByRole('listitem')
        .map((row) => row.querySelector('[title]')?.textContent);
    const dates = [14, 15, 16, 17, 18, 19, 20].map((n) => `auth.log.${String(n)}`);
    expect(names()).toEqual(['x.log', ...dates]);
    // It stays there when somebody says which log it is, and goes when it is its turn.
    await userEvent.selectOptions(await typeOf('x.log'), 'Syslog');
    expect(names()[0]).toBe('x.log');
    await press('Upload 8 files');
    await result();
    expect(sent.map(({ body }) => body.slice(8, 10).trim())).toEqual([
      ...['14', '15', '', '16'],
      ...['17', '18', '19', '20'],
    ]);
  });

  it('invents no machine and no time zone for a log (S71)', async () => {
    const sent = takeUploads();
    renderApp({ path: '/ingest', language: 'en' });
    const zone = new Intl.DateTimeFormat().resolvedOptions().timeZone;
    expect(await screen.findByLabelText('Time zone')).toHaveValue(zone);
    expect(screen.getByLabelText('Host')).toHaveValue('');

    // A web log does not say whose it is, so nobody can leave that out.
    await choose(new File([ACCESS_LOG], 'access.log'));
    expect(await typeOf('access.log')).toHaveValue('nginx_access');
    expect(screen.getByLabelText('Host')).toBeRequired();
    await press('Upload one file');
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Write which machine this log is of.',
    );
    expect(sent).toEqual([]);

    await userEvent.type(screen.getByLabelText('Host'), ' tienda ');
    await press('Upload one file');
    await result();
    expect(sent[0]?.query.get('host')).toBe('tienda');
    const history = screen.getByRole('table', { name: 'Last uploads (this browser)' });
    expect(within(history).getByText('tienda')).toBeInTheDocument();
  });

  it('asks which log it is when nobody recognizes it, and sends nothing before (S72)', async () => {
    const sent = takeUploads();
    renderApp({ path: '/ingest', language: 'en' });
    await screen.findByLabelText('Log files');
    await press('Upload');
    expect(await screen.findByRole('alert')).toHaveTextContent('Choose a file to upload.');

    await choose(new File(['a b c\n'], 'x.log'), new File([AUTH_LOG], 'auth.log'));
    const type = await typeOf('x.log');
    expect(type).toHaveValue('');
    expect(type).toHaveDisplayValue('Not recognized: choose');
    // The other one can go without it.
    await screen.findByRole('button', { name: 'Upload one file' });
    await press('Take out auth.log');
    await press('Upload');
    expect(await screen.findByRole('alert')).toHaveTextContent('Choose which log each file is.');
    await userEvent.selectOptions(type, 'Syslog');
    await userEvent.type(screen.getByLabelText('Host'), 'bad host;rm');
    await press('Upload one file');
    expect(await screen.findByText(/The host may contain letters/)).toBeInTheDocument();
    await userEvent.clear(screen.getByLabelText('Host'));
    await userEvent.type(screen.getByLabelText('Time zone'), 'x');
    await press('Upload one file');
    expect(await screen.findByText('Unknown time zone.')).toBeInTheDocument();
    expect(sent).toEqual([]);
  });

  it('says of what is no text what it is (S72)', async () => {
    renderApp({ path: '/ingest', language: 'en' });
    await choose(
      new File([new Uint8Array([80, 75, 3, 4, 0, 0])], 'logs.zip'),
      new File([], 'empty.log'),
      new File([new Uint8Array([0x1f, 0x8b, 8, 0, 1, 2])], 'auth.log.2.gz'),
    );
    await waitFor(() => expect(rowOf('auth.log.2.gz')).toHaveTextContent('could not be read'));
    // A log that is in use changes between one thing and the other (S81).
    expect(rowOf('auth.log.2.gz')).toHaveTextContent('If it changed since you chose it');
    expect(rowOf('logs.zip')).toHaveTextContent('It is not text.');
    expect(rowOf('empty.log')).toHaveTextContent('It is empty.');
    expect(within(files()).queryByRole('combobox')).not.toBeInTheDocument();
  });

  it('takes the event log of Windows as it is, and what Microsoft 365 exports (S73)', async () => {
    const sent = takeUploads();
    renderApp({ path: '/ingest', language: 'en' });
    const evtx = gunzipSync(readFileSync(join(import.meta.dirname, 'evtx/sysmon.evtx.gz')));
    await choose(new File([new Uint8Array(evtx)], 'Sysmon.evtx'));
    expect(await typeOf('Sysmon.evtx')).toHaveValue('sysmon');
    // Each event says its machine.
    expect(screen.getByLabelText('Host')).not.toBeRequired();
    const record = JSON.stringify({ Workload: 'Exchange', Operation: 'New-InboxRule' });
    const table = `RecordId,AuditData\r\n1,"${record.replaceAll('"', '""')}"\r\n`;
    await choose(new File([table], 'AuditLog.csv'));
    expect(await typeOf('AuditLog.csv')).toHaveValue('m365_audit');
    expect(screen.getByText(/^Microsoft 365 is not a machine/)).toBeVisible();
    await press('Upload 2 files');
    expect(await screen.findByRole('alert')).toHaveTextContent(/^Microsoft 365 is not a machine/);
    await userEvent.type(screen.getByLabelText('Host'), 'contoso');
    await press('Upload 2 files');
    await result();
    const bodies = sent.map(({ body }) => body.trim().split('\n'));
    expect(bodies.find((lines) => lines.length === 1)).toEqual([record]);
    const events = bodies.find((lines) => lines.length === 3) ?? [];
    expect(events.map((line) => (JSON.parse(line) as { Event: object }).Event)).toHaveLength(3);
  });

  it('says where the logs of each system are (S73)', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/ingest', language: 'en' });
    const from = within(await screen.findByRole('group', { name: 'Where they come from' }));
    expect(screen.getByText('/var/log/auth.log*')).toBeInTheDocument();
    await user.click(from.getByRole('button', { name: 'Windows' }));
    expect(screen.queryByText('/var/log/auth.log*')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Copy: wevtutil' }));
    const commands = await navigator.clipboard.readText();
    expect(commands).toContain('\nwevtutil epl Security Security.evtx /ow:true\n');
    // The one name with a space.
    expect(commands).toContain(
      'epl "Microsoft-Windows-Windows Defender/Operational" Defender.evtx',
    );
    expect(commands).toContain('epl OpenSSH/Operational OpenSSH.evtx');
    await user.click(from.getByRole('button', { name: 'Microsoft 365' }));
    expect(screen.getByText(/In Microsoft Purview, open Audit/)).toBeInTheDocument();
  });

  it('takes the files that are dropped anywhere, and opens none (S72)', async () => {
    renderApp({ path: '/ingest', language: 'en' });
    await screen.findByLabelText('Log files');
    const dropped = (type: string, dropFiles: File[], types = ['Files']) =>
      fireEvent(
        window,
        Object.assign(new Event(type, { bubbles: true, cancelable: true }), {
          dataTransfer: { types, files: dropFiles, dropEffect: '' },
        }),
      );
    // `false`: the browser was told not to do what it does.
    expect(dropped('dragover', [])).toBe(false);
    expect(dropped('drop', [new File([AUTH_LOG], 'auth.log')])).toBe(false);
    expect(await typeOf('auth.log')).toHaveValue('linux_auth');
    // Text that somebody drags from a field to another goes on as always.
    expect(dropped('drop', [], ['text/plain'])).toBe(true);
  });

  it('goes on while somebody looks at another page, and stops when they say (S72)', async () => {
    let answer: (response: Response) => void = () => undefined;
    const held = () => new Promise<Response>((resolve) => (answer = resolve));
    const line = '2026-12-20T06:25:01Z web-01 sshd[1]: Connection closed\n';
    const big = line.repeat(Math.ceil((2.5 * MAX_PIECE) / line.length));
    const sent = takeUploads(held, held);
    const { router } = renderApp({ path: '/ingest', language: 'en' });
    await choose(new File([big], 'auth.log'), new File([line.replace('20T', '21T')], 'later.log'));
    await screen.findByRole('button', { name: 'Upload 2 files' });
    await userEvent.type(screen.getByLabelText('Host'), 'web-01');
    await press('Upload 2 files');
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]?.body.length).toBeLessThanOrEqual(MAX_PIECE);
    expect(sent[0]?.body.endsWith('\n')).toBe(true);
    expect(rowOf('later.log')).toHaveTextContent('Waiting');
    expect(within(files()).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '0');
    const leaving = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(leaving);
    expect(leaving.defaultPrevented).toBe(true);

    await act(() => router.navigate('/hosts'));
    await screen.findByRole('heading', { level: 1, name: 'Hosts' });
    act(() => answer(HttpResponse.json(TAKEN)));
    await waitFor(() => expect(sent).toHaveLength(2));
    await act(() => router.navigate('/ingest'));
    expect(await screen.findByLabelText('Host')).toHaveValue('web-01');
    expect(within(files()).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '40');

    await press('Stop');
    act(() => answer(HttpResponse.json(TAKEN)));
    // What was on its way is counted, and nothing else is sent.
    expect(await result()).toHaveTextContent('Accepted: 4');
    expect(sent).toHaveLength(2);
    expect(rowOf('auth.log')).toHaveTextContent('It stopped at 80%');
    window.dispatchEvent(new Event('beforeunload', { cancelable: true }));

    await press('Go on uploading');
    await waitFor(() => expect(rowOf('later.log')).toHaveTextContent('2 lines'));
    expect(sent).toHaveLength(4);
    expect(
      sent
        .slice(0, 3)
        .map(({ body }) => body)
        .join(''),
    ).toBe(big);
    expect(rowOf('auth.log')).toHaveTextContent('6 lines');
  });

  it('waits when the server says so, and goes on where it was after a failure (S72)', async () => {
    const line = '2026-12-20T06:25:01Z web-01 sshd[1]: Connection closed\n';
    const big = line.repeat(Math.ceil((1.5 * MAX_PIECE) / line.length));
    const sent = takeUploads(
      () => new HttpResponse(null, { status: 429, headers: { 'Retry-After': '1' } }),
      () => HttpResponse.json({ ...TAKEN, rejected: 1, rejections: [{ line: 2, reason: 'x' }] }),
      () => new HttpResponse(null, { status: 500 }),
      () => HttpResponse.json({ ...TAKEN, rejected: 1, rejections: [{ line: 2, reason: 'y' }] }),
    );
    renderApp({ path: '/ingest', language: 'en' });
    await choose(new File([big], 'auth.log'));
    await screen.findByRole('button', { name: 'Upload one file' });
    await press('Upload one file');
    expect(await screen.findByText('The server asked to wait')).toBeInTheDocument();
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(sent).toHaveLength(3);
    expect(sent[1]?.body).toBe(sent[0]?.body);
    expect(rowOf('auth.log')).toHaveTextContent('It stopped at');

    await press('Go on uploading');
    await waitFor(() => expect(rowOf('auth.log')).toHaveTextContent('4 lines'));
    expect(sent).toHaveLength(4);
    expect(`${sent[1]?.body ?? ''}${sent[3]?.body ?? ''}`).toBe(big);
    // The number of a line is the one that it has in the file.
    const second = (sent[1]?.body.split('\n').length ?? 0) - 1 + 2;
    expect(await result()).toHaveTextContent(`Line ${second.toLocaleString('en-US')}: y`);
    const kept = JSON.parse(window.localStorage.getItem(UPLOAD_HISTORY_KEY) ?? '[]') as unknown[];
    expect(kept).toHaveLength(1);
  });

  it('says when nothing of that log is read for a while, and goes on afterwards (S90)', async () => {
    const until = '2026-12-29T13:00:00.000Z';
    const sent = takeUploads(() =>
      HttpResponse.json(
        {
          type: 'about:blank',
          title: 'Service Unavailable',
          status: 503,
          detail: `nothing of it is read until ${until}`,
          errors: [{ path: 'log-closed', message: until }],
        },
        { status: 503, headers: { 'Retry-After': '300' } },
      ),
    );
    renderApp({ path: '/ingest', language: 'en' });
    await choose(new File([AUTH_LOG], 'auth.log'));
    await screen.findByRole('button', { name: 'Upload one file' });
    await press('Upload one file');
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Ámbar is not reading this log now');
    expect(alert).toHaveTextContent('Upload it again then');
    // The page does not wait for an hour by itself.
    expect(sent).toHaveLength(1);

    await press(/^(Upload one file|Go on uploading|Try again)$/);
    await waitFor(() => expect(rowOf('auth.log')).toHaveTextContent('2 lines'));
    expect(sent).toHaveLength(2);
  });

  it('does not send the rest of a file that is of another log (S72)', async () => {
    const line = '2026-12-20T06:25:01Z web-01 sshd[1]: Connection closed\n';
    const big = line.repeat(Math.ceil((1.5 * MAX_PIECE) / line.length));
    const sent = takeUploads(() =>
      HttpResponse.json({ ...TAKEN, accepted: 0, rejected: 9, period: null }),
    );
    renderApp({ path: '/ingest', language: 'en' });
    await choose(new File([big], 'auth.log'));
    await userEvent.selectOptions(await typeOf('auth.log'), 'Syslog');
    await press('Upload one file');
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'None of its first lines is of this log.',
    );
    expect(sent).toHaveLength(1);
    expect(await result()).toHaveTextContent('Accepted: 0');
    await userEvent.selectOptions(await typeOf('auth.log'), 'Linux auth.log');
    await press('Upload one file');
    await waitFor(() => expect(rowOf('auth.log')).toHaveTextContent('4 lines'));
    expect(sent.map(({ query }) => query.get('source'))).toEqual([
      'syslog',
      'linux_auth',
      'linux_auth',
    ]);
  });

  it('says that a file was uploaded before, and what its alerts are then (S72)', async () => {
    takeUploads(
      () => HttpResponse.json(TAKEN),
      () => HttpResponse.json({ ...TAKEN, alertsUpdated: 7 }),
    );
    renderApp({ path: '/ingest', language: 'en' });
    await choose(new File([AUTH_LOG], 'auth.log'));
    await typeOf('auth.log');
    expect(screen.queryByText(/You already uploaded one/)).not.toBeInTheDocument();
    await press('Upload one file');
    await result();
    // It grew since, and another name says nothing.
    await choose(new File([AUTH_LOG.repeat(2)], 'auth.log.1'));
    expect(await screen.findByText(/You already uploaded one that begins the same/)).toBeVisible();
    await press('Upload one file');
    // One alert grows once for each delivery that has something of it, so that is no number.
    const box = await result();
    expect(box).toHaveTextContent('New alerts: 0');
    expect(box).toHaveTextContent('was added to alerts that were open already.');
    expect(within(box).getByRole('link', { name: /See the alerts/ })).toBeInTheDocument();
  });

  it('says what was there already, and which alerts are of it (S80)', async () => {
    const there = { ...TAKEN, accepted: 0, repeated: 1_200 };
    takeUploads(
      () => HttpResponse.json(there),
      () => HttpResponse.json({ ...there, accepted: 5 }),
      () => HttpResponse.json({ ...there, accepted: 5, alertsCreated: 2 }),
    );
    renderApp({ path: '/ingest', language: 'en' });
    const uploaded = async (name: string) => {
      await choose(new File([AUTH_LOG], name));
      await typeOf(name);
      await press('Upload one file');
      await waitFor(() => expect(rowOf(name)).toHaveTextContent('There already: 1,200.'));
      return result();
    };
    const all = await uploaded('auth.log.1');
    expect(rowOf('auth.log.1')).toHaveTextContent('New: 0. There already: 1,200.');
    expect(all).toHaveTextContent('Accepted: 0There already: 1,200Rejected: 0');
    expect(all).toHaveTextContent('All of them were there already, so the rules did not look');
    expect(within(all).getByRole('link', { name: /See the alerts/ })).toHaveAttribute(
      'href',
      '/alerts?from=2026-12-20T06%3A25%3A01.000Z&to=2026-12-20T18%3A00%3A00.000Z',
    );
    const history = screen.getByRole('table', { name: 'Last uploads (this browser)' });
    expect(within(history).getByText('1,200 there already')).toBeInTheDocument();

    expect(await uploaded('auth.log.2')).toHaveTextContent('matched the ones that are new.');
    const some = await uploaded('auth.log.3');
    expect(some).toHaveTextContent('New alerts: 2');
    expect(some).not.toHaveTextContent('No rule matched');
  });

  it('says in each piece where the file began, save in one that may be there (S80)', async () => {
    const line = '2026-12-20T06:25:01Z web-01 sshd[1]: Connection closed\n';
    const big = line.repeat(Math.ceil((3.5 * MAX_PIECE) / line.length));
    const [began, later] = [
      '019b0000-0000-7000-8000-000000000001',
      '019b0000-0000-7000-8000-000000000002',
    ];
    const taken = (id: string) => () => HttpResponse.json({ ...TAKEN, began: id });
    const sent = takeUploads(
      () => HttpResponse.error(),
      taken(began),
      () => new HttpResponse(null, { status: 503 }),
      taken(later),
      () => new HttpResponse(null, { status: 403 }),
      taken(later),
    );
    renderApp({ path: '/ingest', language: 'en' });
    await choose(new File([big], 'auth.log'));
    await screen.findByRole('button', { name: 'Upload one file' });
    await press('Upload one file');
    // Without a piece that arrived, it begins.
    for (const [requests, name] of [
      [1, 'Upload one file'],
      [3, 'Go on uploading'],
      [5, 'Go on uploading'],
    ] as const) {
      await waitFor(() => expect(sent).toHaveLength(requests));
      await userEvent.click(await screen.findByRole('button', { name }));
    }
    await waitFor(() => expect(rowOf('auth.log')).toHaveTextContent('8 lines'));
    expect(sent.map(({ query }) => query.get('since'))).toEqual([
      // The first piece does not know yet, sent again or not.
      ...[null, null],
      // The second one was on its way when the server stopped: what is there of it stays once.
      ...[began, null],
      // The third one was refused, so nothing of it is there.
      ...[began, began],
      began,
    ]);
  });

  it('shows the last uploads as cards on a phone, the file name as text (S50)', async () => {
    window.localStorage.setItem(
      UPLOAD_HISTORY_KEY,
      JSON.stringify([
        {
          at: '2026-12-12T15:14:00.000Z',
          fileName: '<img src=x onerror=alert(1)>.log',
          source: 'linux_auth',
          host: 'bastion-01',
          summary: {
            accepted: 1204,
            rejected: 3,
            rejections: [],
            alertsCreated: 2,
            alertsUpdated: 0,
            durationMs: 1800,
          },
        },
      ]),
    );
    const restore = phoneWindow();
    try {
      const { container } = renderApp({ path: '/ingest', language: 'es' });
      const list = await screen.findByRole('list', { name: 'Últimas subidas (este navegador)' });
      expect(screen.queryByRole('table')).not.toBeInTheDocument();
      const card = within(list).getByRole('listitem');
      expect(within(card).getByText('<img src=x onerror=alert(1)>.log')).toBeInTheDocument();
      expect(card).toHaveTextContent('1,204 aceptadas, 3 rechazadas');
      expect(card).toHaveTextContent('auth.log de Linux, bastion-01');
      expect(container.querySelector('img')).toBeNull();
    } finally {
      restore();
    }
  });

  it('ignores a corrupted upload history in localStorage', async () => {
    window.localStorage.setItem(UPLOAD_HISTORY_KEY, '[{"at":"<script>"}]');
    renderApp({ path: '/ingest', language: 'en' });
    expect(await screen.findByText('No uploads yet.')).toBeInTheDocument();
  });

  it('shows a curl example with a bearer token for POST /api/ingest', async () => {
    renderApp({ path: '/ingest', language: 'en' });
    const example = await screen.findByLabelText('Send lines from a server');
    expect(example).toHaveTextContent('/api/ingest?source=linux_auth&tz=');
    expect(example).not.toHaveTextContent('host=');
    expect(example).toHaveTextContent('Authorization: Bearer $INGEST_TOKEN');
  });
});
