/**
 * The Fluent Bit configuration (S14, ARCHITECTURE §2.5): snapshots of the Linux sources and of the
 * Windows channels, what the file must say for the ingest endpoint, and the hostile host names,
 * server addresses and paths that must never reach it.
 */
import {
  BUILT_IN_WINDOWS_CHANNELS,
  MAX_MESSAGE_LENGTH,
  SHIPPER_SOURCES,
  WEB_LOG_SOURCES,
  WINDOWS_CHANNELS,
  type SourceType,
  type WindowsChannel,
} from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { journalEntrySchema } from '../../src/parsers/journald.js';
import { MAX_JSON_LINE_LENGTH } from '../../src/parsers/json-line.js';
import {
  JOURNAL_ENTRY_BYTES,
  JOURNAL_OWN_ENTRIES,
  JOURNAL_TEXT_BYTES,
  JOURNAL_WRITTEN_BYTES,
  JOURNAL_WRITTEN_FIELDS,
  ShipperConfigError,
  fluentBitConfig,
  parseServerUrl,
  type FluentBitOptions,
} from '../../src/shippers/fluent-bit.js';
import { fluentBitOwnEntries, passesFilters } from '../helpers/fluent-bit.js';
import { journalFilter } from '../helpers/journal-filter.js';

const TOKEN = `cnt_${'Q'.repeat(20)}-${'z'.repeat(22)}`;
const SERVER = 'https://siem.example.org';

/** Every non-empty subset, in a fixed order. */
function subsets<T>(items: readonly T[]): T[][] {
  const all: T[][] = [];
  for (let mask = 1; mask < 1 << items.length; mask += 1) {
    all.push(items.filter((_, index) => (mask & (1 << index)) !== 0));
  }
  return all;
}

const linux = (sources: SourceType[], extra: Partial<FluentBitOptions> = {}): FluentBitOptions => ({
  system: 'linux',
  sources,
  host: 'web-01',
  serverUrl: SERVER,
  token: TOKEN,
  ...extra,
});

const windows = (
  channels: WindowsChannel[],
  extra: Partial<FluentBitOptions> = {},
): FluentBitOptions => ({
  system: 'windows',
  sources: ['windows_event'],
  channels,
  host: 'ws-0187',
  serverUrl: SERVER,
  token: TOKEN,
  ...extra,
});

const entrySchema = z.record(z.string(), z.unknown());
const fileSchema = z.object({
  service: entrySchema,
  pipeline: z.object({
    inputs: z.array(entrySchema),
    filters: z.array(entrySchema).optional(),
    outputs: z.array(entrySchema),
  }),
});

/** The file as Fluent Bit's YAML reader sees it. */
function read(text: string) {
  return fileSchema.parse(parse(text));
}

function refusal(options: FluentBitOptions): string {
  try {
    fluentBitConfig(options);
  } catch (err) {
    if (err instanceof ShipperConfigError) return err.message;
    throw err;
  }
  throw new Error('the configuration was made');
}

describe('Fluent Bit configuration: snapshots', () => {
  // Each log alone, and all of them: the auth log and the journal are one or the other.
  const linuxCases: SourceType[][] = [
    ...SHIPPER_SOURCES.linux.map((source) => [source]),
    ['linux_auth', ...WEB_LOG_SOURCES],
    ['journald', ...WEB_LOG_SOURCES],
  ];
  // Each channel alone, the two the form had before S14c, the four it ticks now, and all.
  const windowsCases: WindowsChannel[][] = [
    ...WINDOWS_CHANNELS.map((channel) => [channel]),
    ['security', 'sysmon'],
    [...BUILT_IN_WINDOWS_CHANNELS],
    [...WINDOWS_CHANNELS],
  ];

  it.each(linuxCases.map((sources) => [sources.join('+'), sources] as const))(
    'linux with %s',
    async (name, sources) => {
      const { filename, text } = fluentBitConfig(linux(sources));
      expect(filename).toBe('ambar.yaml');
      await expect(text).toMatchFileSnapshot(`./__snapshots__/linux-${name}.yaml`);
    },
  );

  it.each(windowsCases.map((channels) => [channels.join('+'), channels] as const))(
    'windows with %s',
    async (name, channels) => {
      const { text } = fluentBitConfig(windows(channels));
      await expect(text).toMatchFileSnapshot(`./__snapshots__/windows-${name}.yaml`);
    },
  );

  it.each([
    ['linux', linux(['journald', 'nginx_access'], { ownAuthority: true })],
    ['windows', windows(['security'], { ownAuthority: true })],
  ])('%s with a server that has an authority of its own', async (system, options) => {
    const { text } = fluentBitConfig(options);
    await expect(text).toMatchFileSnapshot(`./__snapshots__/${system}-own-authority.yaml`);
  });

  it('does not depend on the order or repeats of what was chosen', () => {
    expect(fluentBitConfig(linux(['nginx_access', 'linux_auth', 'nginx_access'])).text).toBe(
      fluentBitConfig(linux(['linux_auth', 'nginx_access'])).text,
    );
    expect(fluentBitConfig(windows(['sysmon', 'security'])).text).toBe(
      fluentBitConfig(windows(['security', 'sysmon', 'security'])).text,
    );
  });
});

describe('Fluent Bit configuration: what it tells Fluent Bit', () => {
  it('reads each Linux log under `message` and sends each source in its own request', () => {
    const file = read(fluentBitConfig(linux(['linux_auth', 'nginx_access', 'apache_access'])).text);
    expect(file.service['storage.path']).toBe('/var/lib/fluent-bit/ambar');
    expect(file.pipeline.inputs).toEqual([
      expect.objectContaining({
        name: 'tail',
        tag: 'ambar.apache_access',
        // The log of each site, and the one that Apache has for HTTPS (S68).
        path: '/var/log/apache[2]/*access*.log,/var/log/http[d]/*access*.log,/var/log/http[d]/*access_log',
        key: 'message',
        'storage.type': 'filesystem',
      }),
      expect.objectContaining({
        name: 'tail',
        tag: 'ambar.linux_auth',
        path: '/var/log/auth.log,/var/log/secure',
        key: 'message',
      }),
      expect.objectContaining({
        name: 'tail',
        tag: 'ambar.nginx_access',
        path: '/var/log/nginx/*access*.log',
        exclude_path: '*.gz,*.bz2,*.xz,*.zst,*.zip',
        key: 'message',
        // Which of the sites it was.
        path_key: 'file',
        // A line that is longer than the buffer is skipped, and never arrives (S54).
        buffer_max_size: '256k',
        skip_long_lines: 'on',
      }),
    ]);
    expect(file.pipeline.outputs.map((output) => [output.match, output.uri])).toEqual([
      ['ambar.apache_access', '/api/ingest?source=apache_access&host=web-01&ack=stored'],
      ['ambar.linux_auth', '/api/ingest?source=linux_auth&host=web-01&ack=stored'],
      ['ambar.nginx_access', '/api/ingest?source=nginx_access&host=web-01&ack=stored'],
    ]);
  });

  it('reads a web log where whoever added the host said that it is', () => {
    const paths = {
      nginx_access: ['/opt/npm/data/logs/proxy-host-*_access.log', '/srv/blog/logs/acceso.log'],
    };
    const { inputs } = read(
      fluentBitConfig(linux(['journald', 'nginx_access', 'apache_access'], { paths })).text,
    ).pipeline;
    expect(inputs.map(({ tag, path }) => [tag, path])).toEqual([
      [
        'ambar.apache_access',
        '/var/log/apache[2]/*access*.log,/var/log/http[d]/*access*.log,/var/log/http[d]/*access_log',
      ],
      ['ambar.journald', undefined],
      [
        'ambar.nginx_access',
        '/opt/npm/data/logs/proxy-host-*_access.log,/srv/blog/logs/acceso.log',
      ],
    ]);
  });

  it('takes nothing for a path that Fluent Bit would read as something else', () => {
    for (const path of [
      'var/log/access.log',
      '/var/log/a.log,/etc/shadow',
      '/var/log/${HOME}/access.log',
      '/var/log/"\n      exec: x',
      '/var/log/a b.log',
      '/var/log/../../etc/shadow',
      '/var/log/./access.log',
      '/var//log',
      '/',
      '',
    ]) {
      expect(refusal(linux(['nginx_access'], { paths: { nginx_access: [path] } })), path).toBe(
        'the path of a log is not a path',
      );
    }
  });

  it('cuts a line of the servers that take a megabyte of headers, and does not skip it (S68)', () => {
    const { inputs } = read(
      fluentBitConfig(linux(['caddy_access', 'nginx_access', 'traefik_access'])).text,
    ).pipeline;
    const long = { buffer_max_size: '1m', truncate_long_lines: 'on', skip_long_lines: 'on' };
    expect(inputs[0]).toMatchObject({ tag: 'ambar.caddy_access', ...long });
    expect(inputs[2]).toMatchObject({ tag: 'ambar.traefik_access', ...long });
    // Fluent Bit knows how to since 4.2, so only who needs it asks for it.
    expect(inputs[1]).not.toHaveProperty('truncate_long_lines');
  });

  it('reads the systemd journal from now on, with its own field names, and sends each entry with its time', () => {
    const file = read(fluentBitConfig(linux(['journald', 'nginx_access'])).text);
    expect(file.pipeline.inputs).toEqual([
      {
        name: 'systemd',
        tag: 'ambar.journald',
        db: '/var/lib/fluent-bit/ambar/journald.db',
        // Off by default in Fluent Bit: without it the first start sends the whole journal.
        read_from_tail: 'on',
        lowercase: 'off',
        strip_underscores: 'off',
        'storage.type': 'filesystem',
      },
      expect.objectContaining({ name: 'tail', tag: 'ambar.nginx_access' }),
    ]);
    const [journal, nginx] = file.pipeline.outputs;
    expect(journal).toMatchObject({
      match: 'ambar.journald',
      uri: '/api/ingest?source=journald&host=web-01&ack=stored',
      format: 'json_lines',
      // The journal's time of an entry is the record's, not one of its fields.
      json_date_key: 'date',
      json_date_format: 'iso8601',
      compress: 'gzip',
      'tls.verify_hostname': 'on',
    });
    // A line carries its own time: no key is added to it.
    expect(nginx).toMatchObject({ match: 'ambar.nginx_access', json_date_key: false });
    expect(nginx).not.toHaveProperty('json_date_format');
  });

  it("keeps Fluent Bit's own messages out of what the journal sends (S14b-R01)", () => {
    // Fluent Bit writes a line for every delivery, and as a service its lines go to the
    // journal. Sent like any other entry, each delivery would make the next one, for ever.
    const text = fluentBitConfig(linux(['journald', 'nginx_access'])).text;
    expect(read(text).pipeline.filters?.[0]).toEqual({
      name: 'grep',
      match: 'ambar.journald',
      // By the program journald saw write them (`_EXE`), which no sender can set.
      exclude: '_EXE ^/opt/fluent-bit/bin/fluent-bit',
    });
    // One key and one expression, which does not begin with `/`: Fluent Bit would read
    // `/…/…` as an expression between slashes followed by its options.
    expect(JOURNAL_OWN_ENTRIES).toMatch(/^_EXE \^\/[A-Za-z/-]+$/);
    const sent = (record: Record<string, unknown>) => passesFilters(text, 'ambar.journald', record);
    const own = fluentBitOwnEntries('web-01', '2026-11-30T14:00:05.250000Z');
    expect(own.map(sent)).toEqual([false, false]);
    // Also while its binary is being replaced by an upgrade, as `/proc` then names it.
    expect(sent({ ...own[0], _EXE: '/opt/fluent-bit/bin/fluent-bit (deleted)' })).toBe(false);

    // Everything else is sent: what other programs log, an entry that only calls itself
    // Fluent Bit's (`logger -t fluent-bit`), the same name in another folder, and an entry
    // journald could not name the program of.
    const sshd = {
      SYSLOG_IDENTIFIER: 'sshd',
      MESSAGE: 'Failed password for root from 203.0.113.45 port 40001 ssh2',
      _COMM: 'sshd',
      _EXE: '/usr/sbin/sshd',
    };
    expect(sent(sshd)).toBe(true);
    expect(sent({ ...own[0], _COMM: 'logger', _EXE: '/usr/bin/logger' })).toBe(true);
    expect(sent({ ...own[0], _EXE: '/home/user01/opt/fluent-bit/bin/fluent-bit' })).toBe(true);
    expect(sent({ ...sshd, _EXE: undefined })).toBe(true);
    expect(sent({ ...sshd, _CMDLINE: '/opt/fluent-bit/bin/fluent-bit --version' })).toBe(true);
  });

  describe('the filter that cuts an entry of the journal that somebody made endless (S69)', () => {
    const text = fluentBitConfig(linux(['journald'])).text;
    /** What journald writes of who sent an entry, and nobody else can. */
    const TRUSTED = {
      _PID: '4123',
      _UID: '65534',
      _GID: '65534',
      _COMM: 'python3',
      _EXE: '/usr/bin/python3.12',
      _CMDLINE: 'python3 /tmp/fill-the-journal.py --quietly',
      _HOSTNAME: 'web-01',
      _TRANSPORT: 'journal',
      _SOURCE_REALTIME_TIMESTAMP: '1798414340292450',
    };
    const entry = async (fields: Record<string, string | string[]> = {}) => {
      const filter = await journalFilter(text);
      for (const [name, value] of Object.entries({ ...TRUSTED, ...fields })) {
        filter.put(name, ...[value].flat());
      }
      return filter;
    };
    /** Who wrote it is as it came, and the line is one that the server reads. */
    const expectReadable = (filter: Awaited<ReturnType<typeof entry>>) => {
      for (const [name, value] of Object.entries(TRUSTED)) expect(filter.text(name)).toBe(value);
      expect(filter.written()).toBeLessThan(MAX_JSON_LINE_LENGTH);
    };

    it('is in the file, after the one that leaves out what Fluent Bit says of itself', () => {
      const { filters } = read(text).pipeline;
      expect(filters).toHaveLength(2);
      expect(filters?.[1]).toMatchObject({ name: 'lua', match: 'ambar.journald', call: 'shorten' });
      const code = String(filters?.[1]?.code).split('\n');
      expect(code[1]).toBe('function shorten(tag, timestamp, record)');
      expect(code.at(-2)).toBe('end');
      expect(code).toContain('  return changed and 2 or 0, timestamp, record');
    });

    it('holds an entry to what the server reads of a line, whatever its bytes are', () => {
      // A byte is at most six characters once Fluent Bit writes it, and a thousand fields, which
      // is what journald takes in an entry, have eight more each between them.
      expect(6 * JOURNAL_ENTRY_BYTES + 1024 * 8).toBeLessThan(MAX_JSON_LINE_LENGTH);
      expect(JOURNAL_TEXT_BYTES).toBeLessThan(JOURNAL_ENTRY_BYTES);
      expect(JOURNAL_WRITTEN_BYTES).toBe(MAX_MESSAGE_LENGTH);
      // What the parser reads of what a program writes is what goes on of a long entry.
      const read = Object.keys(journalEntrySchema.shape).filter((name) => /^[A-Z]/.test(name));
      expect([...JOURNAL_WRITTEN_FIELDS].sort()).toEqual(read.sort());
    });

    it('leaves an ordinary entry as it came', async () => {
      const filter = await entry({
        MESSAGE: 'Failed password for root from 203.0.113.45 port 40001 ssh2',
        PRIORITY: '6',
        SYSLOG_FACILITY: '4',
        SYSLOG_IDENTIFIER: 'sshd',
        SYSLOG_PID: '4123',
        SYSLOG_TIMESTAMP: 'Dec 27 19:00:01 ',
        CODE_FILE: 'auth.c',
      });
      const before = filter.names();
      expect(filter.run()).toBe(0);
      expect(filter.names()).toEqual(before);
      expectReadable(filter);
      filter.close();
    });

    it('takes the first of a field that comes several times, and cuts a text at 64 KB', async () => {
      const filter = await entry({ MESSAGE: ['first', 'second', 'third'], X: 'x'.repeat(70_000) });
      expect(filter.run()).toBe(2);
      expect(filter.text('MESSAGE')).toBe('first');
      expect(filter.length('X')).toBe(JOURNAL_TEXT_BYTES);
      expectReadable(filter);
      filter.close();
    });

    it('leaves of a long entry what journald says of it and what the parser reads', async () => {
      const others = Object.fromEntries(
        Array.from({ length: 600 }, (_, n) => [`OTHER_${n}`, 'y'.repeat(1_000)]),
      );
      const filter = await entry({
        MESSAGE: 'somebody made this one long',
        PRIORITY: '6',
        ...others,
      });
      expect(filter.run()).toBe(2);
      expect(filter.names()).toEqual(['MESSAGE', 'PRIORITY', ...Object.keys(TRUSTED)].sort());
      expect(filter.text('MESSAGE')).toBe('somebody made this one long');
      expectReadable(filter);
      filter.close();
    });

    it('does not take a field for one of syslog by how its name begins (review)', async () => {
      // Any user can write a thousand fields with any name: until now the ones that begin with
      // SYSLOG_ stayed, 64 MB of them, and the server made no event of that entry.
      const named = Object.fromEntries(
        Array.from({ length: 1_000 }, (_, n) => [`SYSLOG_X${n}`, 'z'.repeat(2_000)]),
      );
      const filter = await entry({ MESSAGE: 'hello', SYSLOG_IDENTIFIER: 'su', ...named });
      expect(filter.run()).toBe(2);
      expect(filter.names()).toEqual(
        ['MESSAGE', 'SYSLOG_IDENTIFIER', ...Object.keys(TRUSTED)].sort(),
      );
      expectReadable(filter);
      filter.close();
    });

    it('counts what an entry takes once it is written, and not only its bytes (review)', async () => {
      // Three texts of 65,000 control characters are 195 KB, which went on whole, and 1.17 MB as
      // JSON, which the server does not read.
      const filter = await entry({ MESSAGE: 'hello' });
      for (const name of ['A', 'B', 'C']) filter.fill(name, 1, 65_000);
      expect(filter.written()).toBeGreaterThan(MAX_JSON_LINE_LENGTH);
      expect(filter.run()).toBe(2);
      expect(filter.names()).toEqual(['MESSAGE', ...Object.keys(TRUSTED)].sort());
      expectReadable(filter);
      filter.close();
    });

    it('cuts what a program wrote when even what the parser reads is long', async () => {
      const filter = await entry();
      for (const name of JOURNAL_WRITTEN_FIELDS) filter.fill(name, 1, 70_000);
      // Its command is of who wrote it, and stays as long as a text may be.
      filter.fill('_CMDLINE', 1, 70_000);
      expect(filter.run()).toBe(2);
      for (const name of JOURNAL_WRITTEN_FIELDS) {
        expect(filter.length(name)).toBe(JOURNAL_WRITTEN_BYTES);
      }
      expect(filter.length('_CMDLINE')).toBe(JOURNAL_TEXT_BYTES);
      expect(filter.text('_UID')).toBe('65534');
      expect(filter.written()).toBeLessThan(MAX_JSON_LINE_LENGTH);
      filter.close();
    });

    it('leaves whole the long event of Sysmon that came with its line as syslog had it', async () => {
      // journald adds SYSLOG_RAW when it took something off the line: the two are 120 KB.
      const event = `<Event>${'e'.repeat(60_000)}</Event>`;
      const filter = await entry({
        MESSAGE: event,
        SYSLOG_IDENTIFIER: 'sysmon',
        SYSLOG_RAW: `<14>Dec 27 19:00:01 sysmon: ${event}\n`,
        _COMM: 'sysmon',
        _UID: '0',
      });
      expect(filter.run()).toBe(0);
      // The longest that Sysmon writes, with the line again: the line goes, and the event stays.
      const longest = `<Event>${'e'.repeat(JOURNAL_TEXT_BYTES - 15)}</Event>`;
      const more = await entry({
        MESSAGE: longest,
        SYSLOG_IDENTIFIER: 'sysmon',
        SYSLOG_RAW: `<14>Dec 27 19:00:01 sysmon: ${longest}\n`,
      });
      expect(more.run()).toBe(2);
      expect(more.names()).not.toContain('SYSLOG_RAW');
      expect(more.text('MESSAGE')).toBe(longest);
      expectReadable(more);
      filter.close();
      more.close();
    });
  });

  it('filters nothing where no journal is read: a log file does not hold its messages', () => {
    for (const sources of subsets<SourceType>(['linux_auth', 'nginx_access', 'apache_access'])) {
      expect(read(fluentBitConfig(linux(sources)).text).pipeline).not.toHaveProperty('filters');
    }
    for (const channels of subsets(WINDOWS_CHANNELS)) {
      expect(read(fluentBitConfig(windows(channels)).text).pipeline).not.toHaveProperty('filters');
    }
  });

  it('reads the auth log or the journal, never both: every sign-in would be sent twice', () => {
    expect(refusal(linux(['linux_auth', 'journald']))).toBe(
      'linux_auth and journald carry the same events: choose one',
    );
    expect(refusal(linux(['journald', 'apache_access', 'linux_auth']))).toBe(
      'linux_auth and journald carry the same events: choose one',
    );
    expect(refusal(windows(['security'], { sources: ['journald'] }))).toBe(
      'journald is not read on windows',
    );
  });

  it('sends NDJSON with gzip, the token, TLS verifying the certificate and its name, and unlimited retries', () => {
    const file = read(fluentBitConfig(linux(['linux_auth'])).text);
    expect(file.pipeline.outputs).toEqual([
      {
        name: 'http',
        match: 'ambar.linux_auth',
        host: 'siem.example.org',
        port: 443,
        uri: '/api/ingest?source=linux_auth&host=web-01&ack=stored',
        format: 'json_lines',
        json_date_key: false,
        compress: 'gzip',
        header: `Authorization Bearer ${TOKEN}`,
        tls: 'on',
        'tls.verify': 'on',
        // Off by default in Fluent Bit: without it any trusted certificate passes.
        'tls.verify_hostname': 'on',
        retry_limit: 'no_limits',
        'storage.total_limit_size': '500M',
      },
    ]);
  });

  it('reads the Windows channels with their data as named fields', () => {
    const file = read(fluentBitConfig(windows(['security', 'sysmon'])).text);
    expect(file.service['storage.path']).toBe('C:\\Program Files\\fluent-bit\\ambar');
    expect(file.pipeline.inputs).toEqual([
      {
        name: 'winevtlog',
        tag: 'ambar.windows_event',
        channels: 'Security,Microsoft-Windows-Sysmon/Operational',
        // One that is not there kept it from starting (S78).
        ignore_missing_channels: 'on',
        // Fast enough for a burst: what it does not read in time is lost (S54).
        interval_sec: 0,
        interval_nsec: 250_000_000,
        read_limit_per_cycle: 1_843_200,
        db: 'C:\\Program Files\\fluent-bit\\ambar\\winevtlog.sqlite',
        event_data_as_map: 'on',
        string_inserts: 'off',
        read_existing_events: 'off',
        'storage.type': 'filesystem',
      },
    ]);
    expect(file.pipeline.outputs).toHaveLength(1);
    expect(file.pipeline.outputs[0]?.uri).toBe(
      '/api/ingest?source=windows_event&host=ws-0187&ack=stored',
    );
  });

  it('names each Windows channel as Windows does', () => {
    const channelOf = (channel: WindowsChannel) =>
      read(fluentBitConfig(windows([channel])).text).pipeline.inputs[0]?.channels;
    expect(Object.fromEntries(WINDOWS_CHANNELS.map((c) => [c, channelOf(c)]))).toEqual({
      security: 'Security',
      system: 'System',
      powershell: 'Microsoft-Windows-PowerShell/Operational',
      // The space is part of the name; Fluent Bit splits the list at its commas only.
      defender: 'Microsoft-Windows-Windows Defender/Operational',
      openssh: 'OpenSSH/Operational',
      sysmon: 'Microsoft-Windows-Sysmon/Operational',
    });
  });

  it('keeps the path a reverse proxy puts in front of the API, and the port', () => {
    const file = read(
      fluentBitConfig(
        linux(['linux_auth'], { serverUrl: 'https://siem.example.org:8443/centinela/' }),
      ).text,
    );
    expect(file.pipeline.outputs[0]).toMatchObject({
      host: 'siem.example.org',
      port: 8443,
      uri: '/centinela/api/ingest?source=linux_auth&host=web-01&ack=stored',
    });
  });

  it('trusts the authority of the installation where it has its own, in each request', () => {
    const files = [
      linux(['linux_auth', 'nginx_access'], { ownAuthority: true }),
      windows(['security'], { ownAuthority: true }),
    ].map((options) => read(fluentBitConfig(options).text).pipeline.outputs);
    expect(files.flat().map((output) => output['tls.ca_file'])).toEqual([
      '/var/lib/fluent-bit/ambar/ambar-ca.crt',
      '/var/lib/fluent-bit/ambar/ambar-ca.crt',
      'C:\\Program Files\\fluent-bit\\ambar\\ambar-ca.crt',
    ]);
    expect(files.flat().every((output) => output['tls.verify'] === 'on')).toBe(true);
    // Without one, Fluent Bit asks the machine whom it trusts.
    expect(fluentBitConfig(linux(['linux_auth'])).text).not.toContain('ca_file');
    const local = { serverUrl: 'http://localhost:8080', ownAuthority: true };
    expect(fluentBitConfig(linux(['linux_auth'], local)).text).not.toContain('centinela-ca');
  });

  it('allows plain HTTP only to this machine, and then says TLS is off', () => {
    for (const [url, host] of [
      ['http://localhost:8080', 'localhost'],
      ['http://127.0.0.1:3000', '127.0.0.1'],
      ['http://[::1]:3000', '::1'],
    ] as const) {
      const output = read(fluentBitConfig(linux(['linux_auth'], { serverUrl: url })).text).pipeline
        .outputs[0];
      expect(output).toMatchObject({ host, tls: 'off' });
      expect(output).not.toHaveProperty('tls.verify');
      expect(output).not.toHaveProperty('tls.verify_hostname');
    }
  });
});

describe('Fluent Bit configuration: hostile input', () => {
  const hostileHosts = [
    '',
    'web 01',
    'web-01\nservice:',
    'web-01\r\n  - name: exec',
    'web-01"',
    "web-01'",
    'web-01: x',
    'web-01 # x',
    'web-01&source=linux_auth',
    'web-01?x',
    'a/b',
    'a\\b',
    '$(id)',
    '`id`',
    '{a}',
    '[a]',
    'ñandú',
    'web-01\u2028x',
    'web\u0000',
    'x'.repeat(256),
  ];

  it.each(hostileHosts.map((host) => [JSON.stringify(host), host] as const))(
    'refuses the host name %s',
    (_label, host) => {
      expect(refusal(linux(['linux_auth'], { host }))).toMatch(/host name/);
    },
  );

  const hostileUrls = [
    'http://siem.example.org',
    'http://10.0.0.5:3000',
    'ftp://siem.example.org',
    'javascript:alert(1)',
    'file:///etc/passwd',
    'https://admin:secret@siem.example.org',
    'https://siem.example.org/?source=x',
    'https://siem.example.org/#x',
    'https://siem.example.org/a b',
    'https://siem.example.org\n/',
    'https://siem.exa\tmple.org',
    'https://siem.example.org\\api',
    'https://siem.example.org/%0aservice:',
    'https://siem.example.org/"x"',
    'https://siem.example.org/a:b',
    'https://siem_example.org',
    'https://siem.example.org:0',
    `https://siem.example.org/${'a/'.repeat(9)}`,
    `https://siem.example.org/${'a'.repeat(65)}`,
    `https://${'a'.repeat(2050)}.org`,
    'https://',
    'not a url',
    'https://siem.example.org\u0085/',
    'https://siem.example.org\u00a0/',
  ];

  it.each(hostileUrls.map((url) => [JSON.stringify(url), url] as const))(
    'refuses the server address %s',
    (_label, serverUrl) => {
      expect(() => parseServerUrl(serverUrl)).toThrow(ShipperConfigError);
      refusal(linux(['linux_auth'], { serverUrl }));
    },
  );

  it('refuses them for a host that reads its journal too, whose new lines hold nothing typed', () => {
    for (const host of hostileHosts) {
      expect(refusal(linux(['journald'], { host }))).toMatch(/host name/);
    }
    for (const serverUrl of hostileUrls) {
      // Throws if the configuration is made.
      refusal(linux(['journald', 'nginx_access'], { serverUrl }));
    }
    // The systemd input and the filter are the same lines whatever name, address and
    // token were given, and the journal's output differs only where every output does.
    const one = read(fluentBitConfig(linux(['journald'])).text).pipeline;
    const other = read(
      fluentBitConfig(
        linux(['journald'], {
          host: 'A.B-c_d',
          serverUrl: 'https://[2001:db8::7]:8443/centinela/',
          token: `cnt_${'x'.repeat(43)}`,
        }),
      ).text,
    ).pipeline;
    expect(other.inputs).toEqual(one.inputs);
    expect(other.filters).toEqual(one.filters);
    const typed = ['host', 'port', 'uri', 'header'];
    const fixed = (output: Record<string, unknown> | undefined) =>
      Object.entries(output ?? {}).filter(([key]) => !typed.includes(key));
    expect(fixed(other.outputs[0])).toEqual(fixed(one.outputs[0]));
    expect(other.outputs[0]).toMatchObject({
      host: '2001:db8::7',
      port: 8443,
      uri: '/centinela/api/ingest?source=journald&host=A.B-c_d&ack=stored',
      header: `Authorization Bearer cnt_${'x'.repeat(43)}`,
    });
  });

  it('writes an international host name the way DNS knows it', () => {
    expect(parseServerUrl('https://ñandú.example/')).toEqual({
      host: 'xn--and-6ma2c.example',
      port: 443,
      tls: true,
      prefix: '',
    });
  });

  it('refuses a token that is not one, sources the system does not have, and no channel', () => {
    expect(refusal(linux(['linux_auth'], { token: 'cnt_a b' }))).toBe('the token is not a token');
    expect(refusal(linux(['linux_auth'], { token: `${TOKEN}\nx` }))).toBe(
      'the token is not a token',
    );
    expect(refusal(linux([]))).toBe('choose at least one source');
    expect(refusal(linux(['windows_event']))).toBe('windows_event is not read on linux');
    expect(refusal(windows(['security'], { sources: ['linux_auth'] }))).toBe(
      'linux_auth is not read on windows',
    );
    expect(refusal(windows([]))).toBe('choose at least one Windows channel');
  });

  it('writes every accepted value back exactly, whatever characters it uses', () => {
    const hosts = ['a', 'A.B-c_d', '0', '..', '-x-', 'x'.repeat(255)];
    for (const host of hosts) {
      const file = read(fluentBitConfig(linux(['nginx_access'], { host })).text);
      expect(file.pipeline.outputs[0]?.uri).toBe(
        `/api/ingest?source=nginx_access&host=${host}&ack=stored`,
      );
    }
  });
});
