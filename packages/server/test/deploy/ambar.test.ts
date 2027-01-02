/**
 * `deploy/ambar` (S43): what it asks for, what it writes and what it says, with a Docker that
 * only writes down what it was told. That the containers work is seen with real ones
 * (docs/decisions/S43.md).
 */
import { execFile, execFileSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { readdirSync } from 'node:fs';
import {
  chmod,
  chown,
  cp,
  mkdir,
  mkdtemp,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { loadConfig } from '../../src/config.js';
import { migrationsDir } from '../../src/db/migrate.js';
import { repoRoot } from '../../src/paths.js';
import { TEST_AUTHORITY, TEST_AUTHORITY_FINGERPRINT } from '../helpers/certificates.js';

const FAKE_DOCKER = `#!/bin/bash
printf '%s\\n' "$*" >> "$FAKE/calls"
printf '[%s] %s\\n' "$COMPOSE_PROFILES" "$*" >> "$FAKE/asked"
case "$*" in
  *' up --detach '*) echo "$PROXY_CONFIGURATION" >> "$FAKE/proxies"; echo "with $COMPOSE_PROFILES" >> "$FAKE/profiles"; : > "$FAKE/database"; rm -f "$FAKE/stopped" ;;
  'info --format {{.SecurityOptions}}') cat "$FAKE/security" 2>/dev/null ;;
  'info --format'*) echo "$FAKE" ;;
  'volume inspect ambar_database') [ -e "$FAKE/database" ] ;;
  'volume inspect --format {{.CreatedAt}} ambar_database') cat "$FAKE/made" ;;
  *' exec -T proxy cat '*) cat "$FAKE/root.crt" ;;
  *' exec -T server node -e '*) [ -e "$FAKE/nobody" ] ;;
  *' ps --all --quiet '*) echo "id-of-\${@: -1}" ;;
  'inspect --format '*) cat "$FAKE/\${@: -1}" 2>/dev/null || echo 'running healthy' ;;
  *' build --pull') [ ! -e "$FAKE/broken" ] && echo "$BUILT_FROM" > "$FAKE/built-from" ;;
  'image inspect --format '*) [ ! -e "$FAKE/no-\${@: -1}" ] && cat "$FAKE/built-from" ;;
  *' run --rm --no-deps -T backup now') [ ! -e "$FAKE/bad-copy" ] ;;
  *' run --rm --no-deps -T backup restore '*) echo "$BACKUP_DIR" > "$FAKE/restored-from"; [ ! -e "$FAKE/bad-copy" ] ;;
  *' exec -T backup bash /ambar/backup.sh last') cat "$FAKE/last" ;;
  *' exec -T postgres psql '*) [ ! -e "$FAKE/stopped" ] && cat "$FAKE/migration" ;;
  *' run --rm --no-deps -T proxy tar '*) cat > "$FAKE/given" ;;
esac
`;
const FAKE_CURL = `#!/bin/bash
printf 'curl %s\\n' "$*" >> "$FAKE/calls"
cat "$FAKE/answer"
exit "$(cat "$FAKE/status" 2>/dev/null || echo 0)"
`;
/** Who runs it: root unless the test says another one. */
const FAKE_ID = `#!/bin/bash
if [ "$*" = -u ]; then cat "$FAKE/uid" 2>/dev/null || echo 0; else PATH=\${PATH#*:} exec id "$@"; fi
`;
/** Only root gives a file to somebody else, and a test is not root everywhere. */
const FAKE_CHOWN = `#!/bin/bash
printf 'chown %s\\n' "$*" >> "$FAKE/calls"
`;
const KEY = '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n';

const composeSchema = z.object({
  services: z.record(
    z.string(),
    z.object({
      ports: z.array(z.string()).optional(),
      profiles: z.array(z.string()).optional(),
      environment: z.record(z.string(), z.string()).optional(),
      cap_drop: z.array(z.string()).optional(),
      cap_add: z.array(z.string()).optional(),
    }),
  ),
  networks: z.record(z.string(), z.object({ internal: z.boolean().optional() }).nullable()),
});

/** Listens on a port that nobody uses, and says which. */
async function listen(): Promise<{ port: string; close: () => Promise<void> }> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: String((server.address() as AddressInfo).port),
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

/** The same over UDP. */
async function listenUdp(): Promise<{ port: string; close: () => Promise<void> }> {
  const socket = createSocket('udp4');
  await new Promise<void>((resolve) => socket.bind(0, '127.0.0.1', resolve));
  return {
    port: String(socket.address().port),
    close: () => new Promise((resolve) => socket.close(() => resolve())),
  };
}

const lastMigration =
  readdirSync(migrationsDir)
    .filter((file) => file.endsWith('.sql'))
    .sort()
    .at(-1)
    ?.replace('.sql', '') ?? '';

describe.skipIf(process.platform !== 'linux')('deploy/ambar', () => {
  let folder: string;
  let fake: string;
  /** Free on this machine. */
  let port: string;

  beforeEach(async () => {
    const free = await listen();
    port = free.port;
    await free.close();
    folder = await mkdtemp(join(tmpdir(), 'ambar-deploy-'));
    fake = join(folder, 'fake');
    await cp(join(repoRoot, 'deploy'), join(folder, 'deploy'), {
      recursive: true,
      // What an installation of this machine has is not part of the test.
      filter: (path) => !/\/(\.env|authority|certificate)$/.test(path),
    });
    await mkdir(join(folder, 'packages', 'server'), { recursive: true });
    await cp(migrationsDir, join(folder, 'packages', 'server', 'migrations'), { recursive: true });
    await cp(join(repoRoot, '.env.example'), join(folder, '.env.example'));
    await cp(join(folder, 'deploy', 'caddy'), fake, { recursive: true });
    await write('docker', FAKE_DOCKER, 0o755);
    await write('curl', FAKE_CURL, 0o755);
    await write('id', FAKE_ID, 0o755);
    await write('chown', FAKE_CHOWN, 0o755);
    await write('calls', '');
    await write('nobody', '');
    await write('root.crt', TEST_AUTHORITY);
    await write('answer', '{"status":"ok","db":"ok"}');
    await write('last', '20261225T080000Z\t5\n');
    await write('migration', `${lastMigration}\n`);
  });
  afterEach(() => rm(folder, { recursive: true, force: true }));

  async function write(name: string, text: string, mode = 0o644): Promise<string> {
    const path = join(fake, name);
    await writeFile(path, text);
    await chmod(path, mode);
    return path;
  }

  /** Runs it with nobody at the keyboard. */
  function ambar(args: readonly string[], language = 'en_US.UTF-8', more = {}) {
    return new Promise<{ code: number; out: string }>((resolve) => {
      const env = {
        PATH: `${fake}:/usr/bin:/bin`,
        LANG: language,
        FAKE: fake,
        HOME: folder,
        ...more,
      };
      const child = execFile(
        join(folder, 'deploy', 'ambar'),
        [...args],
        { env },
        (error, stdout, stderr) =>
          resolve({ code: Number(error?.code ?? 0), out: `${stdout}${stderr}` }),
      );
      child.stdin?.end();
    });
  }
  const install = (...args: string[]) =>
    ambar(['install', '--host', 'siem.lan', '--port', port, '--copies', copies(), ...args]);
  /** As `compose down --volumes` and deleting its settings: nothing of it is left. */
  const uninstall = async () => {
    await rm(join(folder, 'deploy', '.env'));
    await rm(join(fake, 'database'));
  };
  /** What `git pull` brings when there is a new version. */
  const newVersion = (text = '{ "version": "9.9.9" }') =>
    writeFile(join(folder, 'package.json'), `${text}\n`);
  const builds = async () =>
    (await calls()).filter((call) => call.endsWith(' build --pull')).length;
  const copies = () => join(folder, 'copies of ambar');
  const calls = async () => (await readFile(join(fake, 'calls'), 'utf8')).trim().split('\n');
  async function settings(): Promise<Record<string, string>> {
    const text = await readFile(join(folder, 'deploy', '.env'), 'utf8');
    return Object.fromEntries(
      [...text.matchAll(/^([A-Z_]+)=(.*)$/gm)].map(([, name, value]) => [name ?? '', value ?? '']),
    );
  }
  const exists = (path: string) =>
    stat(join(folder, 'deploy', path)).then(
      () => true,
      () => false,
    );
  const modeOf = async (path: string) =>
    ((await stat(join(folder, 'deploy', path))).mode & 0o777).toString(8);

  it('writes the settings and new secrets, starts it and gives the link of the first account', async () => {
    const { code, out } = await install();
    expect(out).toContain('Ámbar is running.');
    expect(code).toBe(0);
    const written = await settings();
    expect(written).toMatchObject({
      AMBAR_HOST: 'siem.lan',
      HTTPS_PORT: port,
      CERTIFICATE: 'own-authority',
      HTTPS_CA_FILE: '/run/authority/ca.crt',
      EVENT_RETENTION_DAYS: '90',
      BACKUP_DIR: copies(),
      BACKUP_TIME: '03:00',
    });
    expect(written['BACKUP_TIMEZONE']).toMatch(/^[A-Za-z_/+-]+$/);
    // The copies have every secret.
    expect((await stat(copies())).mode & 0o777).toBe(0o700);
    expect(out).toContain(`https://siem.lan:${port}/setup#code=${written['SETUP_CODE']}`);
    expect(await modeOf('.env')).toBe('600');
    // No other secret is on the screen, where somebody could take a picture of it.
    for (const name of ['DATABASE_PASSWORD', 'SESSION_SECRET', 'INGEST_TOKEN']) {
      expect(written[name]).toMatch(/^[0-9a-f]{64}$/);
      expect(out).not.toContain(written[name]);
    }
    expect(out).not.toContain(written['CONNECTOR_SECRET_KEY']);
    // What nobody was asked, said before it takes some minutes to build it (S92).
    expect(out).toContain(
      `It opens at https://siem.lan:${port}. This installation signs its certificate. ` +
        `It keeps 90 days of events, and the copies go to ${copies()}.`,
    );
    expect(out).not.toContain('Name or address');
    expect(out).toContain('That folder is in the same disk as the database');
    const [build, up] = (await calls()).filter((call) => / (build|up) /.test(call));
    expect(build).toMatch(/--env-file \S+\/deploy\/\.env build --pull$/);
    expect(up).toContain(' up --detach --wait ');
    // Everybody can read the certificate of the authority: the server gives it to the hosts.
    const authority = await readFile(join(folder, 'deploy', 'authority', 'ca.crt'), 'utf8');
    expect(authority).toBe(TEST_AUTHORITY);
    expect(await modeOf('authority/ca.crt')).toBe('644');
    expect(out).toContain(TEST_AUTHORITY_FINGERPRINT);
  });

  // To build is to ask Docker Hub and npm, which many machines reach only on the day of the
  // installation: with the rest closed, no setting could be changed any more (S78).
  it('asks nobody outside for a change in the settings, nor to turn syslog on and off', async () => {
    await install();
    expect(await builds()).toBe(1);
    expect((await ambar(['apply'])).code).toBe(0);
    const { port: free, close } = await listen();
    await close();
    expect((await ambar(['syslog', 'on', '--port', free])).code).toBe(0);
    expect((await ambar(['syslog', 'off'])).code).toBe(0);
    expect(await builds()).toBe(1);
    // Everything was built then, the collector with the others.
    const asked = await readFile(join(fake, 'asked'), 'utf8');
    expect(asked).toMatch(/^\[syslog\] compose .* build --pull$/m);
    expect((await calls()).filter((call) => / up --detach /.test(call))).toHaveLength(4);
  });

  it('builds a new version, what is not there, what failed and when it is told to', async () => {
    await install();
    await newVersion();
    await ambar(['apply']);
    expect(await builds()).toBe(2);
    await ambar(['apply']);
    expect(await builds()).toBe(2);

    // Somebody took an image away, as `docker system prune --all` does.
    await write('no-ambar-collector', '');
    await ambar(['apply']);
    expect(await builds()).toBe(3);
    await rm(join(fake, 'no-ambar-collector'));

    await newVersion('{ "version": "10.0.0" }');
    await write('broken', '');
    expect((await ambar(['apply'])).out).toContain('It could not be built');
    await rm(join(fake, 'broken'));
    expect((await ambar(['apply'])).code).toBe(0);
    expect(await builds()).toBe(5);

    await ambar(['apply', '--rebuild']);
    expect(await builds()).toBe(6);
    const odd = await ambar(['apply', '--rebuil']);
    expect(odd.code).toBe(1);
    expect(odd.out).toContain('There is no option --rebuil');
  });

  it('takes for the code all that the images are made of', async () => {
    const script = await readFile(join(repoRoot, 'deploy', 'ambar'), 'utf8');
    const code = (/^CODE=\((.*)\)$/m.exec(script)?.[1] ?? '').split(' ');
    for (const workspace of ['server', 'web', 'collector']) {
      const file = await readFile(join(repoRoot, 'packages', workspace, 'Dockerfile'), 'utf8');
      const taken = [...file.matchAll(/^COPY (?!--from)(.+) \S+$/gm)].flatMap(
        ([, sources]) => sources?.split(' ') ?? [],
      );
      expect(taken.length).toBeGreaterThan(5);
      expect(taken.filter((path) => !code.includes(path.split('/')[0] ?? ''))).toEqual([]);
    }
  });

  it('writes what the server takes in production', async () => {
    await install('--days', '30');
    const { services, networks } = composeSchema.parse(
      parseYaml(await readFile(join(repoRoot, 'deploy', 'compose.yml'), 'utf8'), { merge: true }),
    );
    const written = await settings();
    /** As Docker Compose reads `${NAME}`, `${NAME:-other}`, `${NAME:+other}` and `${NAME:?why}`. */
    const filled = (text: string) =>
      text.replace(
        /\$\{([A-Z_]+)(?::([-+?])([^}]*))?\}/g,
        (_all: string, name: string, how?: string, other?: string) => {
          const value = written[name] ?? '';
          if (how === '+') return value === '' ? '' : (other ?? '');
          if (value !== '') return value;
          expect(how, `${name} is not in .env`).toBe('-');
          return other ?? '';
        },
      );
    const environment = Object.fromEntries(
      Object.entries(services['server']?.environment ?? {}).map(([name, value]) => [
        name,
        filled(value),
      ]),
    );
    const config = loadConfig({ ...written, ...environment });
    expect(config).toMatchObject({
      isProduction: true,
      admin: null,
      setupCode: written['SETUP_CODE'],
      trustProxy: 2,
      httpsCaFile: '/run/authority/ca.crt',
      retention: { days: 30, maxBytes: null },
      archiveDir: null,
    });
    expect(config.connectors.secretKey).toHaveLength(32);
    // Only the proxy listens outside until somebody turns syslog on, and the database has no way out.
    const open = Object.entries(services).filter(([, { ports }]) => ports);
    expect(open.map(([name, { profiles }]) => [name, profiles])).toEqual([
      ['proxy', undefined],
      ['syslog', ['syslog']],
    ]);
    expect(services['proxy']?.ports?.map(filled)).toContain(`${port}:443`);
    expect(networks['data']).toEqual({ internal: true });
    // Nothing else is missing in what was written.
    Object.values(services).forEach(({ environment: values = {} }) => {
      Object.values(values).forEach(filled);
    });
  });

  it('makes other secrets each time', async () => {
    await install();
    const first = await settings();
    await uninstall();
    await install();
    const second = await settings();
    for (const name of [
      'SETUP_CODE',
      'DATABASE_PASSWORD',
      'SESSION_SECRET',
      'INGEST_TOKEN',
      'CONNECTOR_SECRET_KEY',
    ]) {
      expect(second[name]).not.toBe(first[name]);
    }
  });

  it('speaks the language of whoever runs it', async () => {
    const { out } = await ambar(
      ['install', '--host', '10.0.0.5', '--port', port, '--copies', copies()],
      'es_PE.UTF-8',
    );
    expect(out).toContain('Crea tu cuenta en este enlace.');
    expect(out).toContain(`https://10.0.0.5:${port}/setup#code=`);
    expect((await ambar([], 'es_PE.UTF-8')).out).toMatch(/^Uso:/);
    // It goes on in the language of its installation, whatever that of the machine is (S92).
    expect(await settings()).toMatchObject({ AMBAR_LANGUAGE: 'es' });
    expect((await ambar(['--help'])).out).toMatch(/^Uso:/);
    expect((await ambar(['check'])).out).toContain('está en marcha');
    expect((await ambar(['--help'], 'es_PE.UTF-8', { AMBAR_LANGUAGE: 'en' })).out).toMatch(
      /^Usage:/,
    );
    expect((await ambar(['nothing'])).code).toBe(2);
  });

  it.each([
    'https://siem.lan',
    'siem.lan:8443',
    'siem lan',
    '-siem.lan',
    'siem..lan',
    'siem_1.lan',
    'siem.lan;reboot',
    '$(reboot)',
    '300.1.1.1',
    'a'.repeat(64),
    `${'a.'.repeat(130)}lan`,
  ])('does not take %s as a name', async (host) => {
    const { code, out } = await ambar(['install', '--host', host, '--port', port]);
    expect(code).toBe(1);
    expect(out).toContain('is not a name or an address');
    expect(await exists('.env')).toBe(false);
  });

  it.each([
    [['--days', '0'], 'from 1 to 3650'],
    [['--days', 'ninety'], 'from 1 to 3650'],
    [['--port', '70000'], 'from 1 to 65535'],
    [['--certificate', 'mine'], 'public, own-authority or files'],
    [['--certificate', 'public'], "Let's Encrypt does not sign siem.lan"],
    [['--certificate', 'files'], '--certificate-file'],
    [['--what', 'x'], 'There is no option --what'],
    [['--days'], '--days needs a value'],
    [['--copies', 'backups'], 'The folder of the copies is a whole path'],
    [['--copies', '/mnt/$(reboot)'], 'The folder of the copies is a whole path'],
    [['--copies', '/mnt:/etc'], 'The folder of the copies is a whole path'],
  ])('says what is wrong with %j, and writes nothing', async (args, says) => {
    const { code, out } = await install(...args);
    expect(code).toBe(1);
    expect(out).toContain(says);
    expect(await exists('.env')).toBe(false);
    expect((await calls()).filter((call) => / (build|up) /.test(call))).toEqual([]);
  });

  it('asks for a certificate that everybody knows only when it is told to', async () => {
    const named = await install('--host', 'SIEM.example.com');
    expect(named.code).toBe(0);
    expect(await settings()).toMatchObject({
      AMBAR_HOST: 'siem.example.com',
      CERTIFICATE: 'own-authority',
    });
  });

  it('takes the certificate that the organization has, and does not leave its key to others', async () => {
    const certificate = await write('its.crt', TEST_AUTHORITY);
    const key = await write('its.key', KEY);
    const files = ['--certificate-file', certificate, '--key-file', key];
    expect((await install(...files, '--authority-file', certificate)).code).toBe(0);
    expect(await settings()).toMatchObject({
      CERTIFICATE: 'files',
      HTTPS_CA_FILE: '/run/authority/ca.crt',
    });
    expect(await modeOf('certificate')).toBe('700');
    expect(await modeOf('certificate/key.pem')).toBe('600');
    expect(await readFile(join(folder, 'deploy', 'certificate', 'key.pem'), 'utf8')).toBe(KEY);
    // It was given, and not taken from the proxy.
    expect((await calls()).some((call) => call.includes('proxy cat'))).toBe(false);

    await uninstall();
    await install(...files);
    expect((await settings())['HTTPS_CA_FILE']).toBe('');
  });

  it('gives the proxy, which is what the network reaches, no way to read the files of others', async () => {
    // With DAC_READ_SEARCH Docker lets a container open a file by its number in the disk, whatever
    // folder of it the container was given: with the folder of the certificate alone, a program
    // with the capabilities of the proxy read deploy/.env and /etc/shadow of the machine.
    const { services } = composeSchema.parse(
      parseYaml(await readFile(join(repoRoot, 'deploy', 'compose.yml'), 'utf8'), { merge: true }),
    );
    expect(services['proxy']).toMatchObject({ cap_drop: ['ALL'], cap_add: ['NET_BIND_SERVICE'] });
    for (const [name, { cap_add: added = [] }] of Object.entries(services)) {
      expect(added, name).not.toContain('DAC_READ_SEARCH');
      expect(added, name).not.toContain('SYS_ADMIN');
    }
  });

  describe('the key of a certificate of the organization', () => {
    const files = async () => [
      '--certificate-file',
      await write('its.crt', TEST_AUTHORITY),
      '--key-file',
      await write('its.key', KEY),
    ];
    /** As when somebody who is not root installed it: the files are theirs. */
    const notOfRoot = async () => {
      if (process.getuid?.() !== 0) return;
      for (const path of ['certificate', 'certificate/key.pem', 'certificate/certificate.pem']) {
        await chown(join(folder, 'deploy', path), 1000, 1000);
      }
    };
    const given = async () => (await calls()).filter((call) => call.startsWith('chown '));

    it('is left to root, who reads it in the proxy without a capability for it', async () => {
      expect((await install(...(await files()))).code).toBe(0);
      await notOfRoot();
      await write('calls', '');
      expect((await ambar(['apply'])).code).toBe(0);
      expect(await given()).toEqual([`chown -R 0:0 ${join(folder, 'deploy', 'certificate')}`]);
      const done = await calls();
      expect(done.findIndex((call) => call.startsWith('chown '))).toBeLessThan(
        done.findIndex((call) => call.includes(' up --detach ')),
      );
    });

    it('is not put in its place by somebody who is not root, who could not leave it to root', async () => {
      await write('uid', '1000\n');
      const { code, out } = await install(...(await files()));
      expect(code).toBe(1);
      expect(out).toContain('run it with sudo');
      expect(await exists('.env')).toBe(false);
      expect(await exists('certificate/key.pem')).toBe(false);

      // One that was installed so before, when the proxy could read what was not its own.
      await write('uid', '0\n');
      await install(...(await files()));
      await notOfRoot();
      await write('uid', '1000\n');
      await write('calls', '');
      const applied = await ambar(['apply']);
      expect(applied.code).toBe(1);
      expect(applied.out).toContain('sudo ./deploy/ambar apply');
      expect((await calls()).filter((call) => / (build|up) /.test(call))).toEqual([]);
      expect(await given()).toEqual([]);
    });
  });

  it.each([
    ['a key with a password', KEY.replaceAll('PRIVATE', 'ENCRYPTED PRIVATE'), 'has a password'],
    ['something else', 'not a key', '--key-file has to be a key'],
  ])('does not take %s', async (_what, text, says) => {
    const certificate = await write('its.crt', TEST_AUTHORITY);
    const key = await write('its.key', text);
    const { code, out } = await install('--certificate-file', certificate, '--key-file', key);
    expect(code).toBe(1);
    expect(out).toContain(says);
    expect(await exists('certificate/key.pem')).toBe(false);
  });

  it('does not take a port that another program uses', async () => {
    const other = await listen();
    try {
      const { code, out } = await install('--port', other.port);
      expect(code).toBe(1);
      // With its name, in a machine that says it.
      expect(out).toMatch(
        new RegExp(`Another program( \\([^)]+\\))? uses the port ${other.port}\\.`),
      );
    } finally {
      await other.close();
    }
  });

  it('is not installed twice: the second time would lose the secrets', async () => {
    await install();
    const before = await settings();
    const again = await install();
    expect(again.code).toBe(1);
    expect(again.out).toContain(`already installed here, at https://siem.lan:${port}`);
    expect(await settings()).toEqual(before);
  });

  it('says how to finish the one that was left halfway, before there was anything', async () => {
    await write('broken', '');
    expect((await install()).code).toBe(1);
    const before = await settings();
    const again = await install();
    expect(again.code).toBe(1);
    expect(again.out).toContain('was left halfway here');
    expect(again.out).not.toContain('already installed');
    await rm(join(fake, 'broken'));
    expect((await ambar(['apply'])).code).toBe(0);
    expect(await settings()).toEqual(before);
    expect((await install()).out).toContain('already installed here');
  });

  it('does not leave the database of an earlier installation without its password', async () => {
    await write('database', '');
    const { code, out } = await install();
    expect(code).toBe(1);
    expect(out).toContain('the database of an earlier installation');
    expect(await exists('.env')).toBe(false);
  });

  it('says how to go on when it could not be built', async () => {
    await write('broken', '');
    const { code, out } = await install();
    expect(code).toBe(1);
    expect(out).toContain('When it is solved: ./deploy/ambar apply');
    await rm(join(fake, 'broken'));
    const applied = await ambar(['apply']);
    expect(applied.out).toContain(`https://siem.lan:${port}/setup#code=`);
    // That nobody has an account yet is something to do, and not a failure.
    expect(applied.code).toBe(0);
  });

  it('starts the proxy again when its certificate is another, and only then', async () => {
    const certificate = await write('its.crt', TEST_AUTHORITY);
    const key = await write('its.key', KEY);
    await install('--certificate-file', certificate, '--key-file', key);
    await ambar(['apply']);
    await writeFile(join(folder, 'deploy', 'certificate', 'certificate.pem'), 'the next one');
    await ambar(['apply']);
    const [first, same, other] = (await readFile(join(fake, 'proxies'), 'utf8')).split('\n');
    expect(first).toMatch(/^[0-9a-f]{16}$/);
    expect(same).toBe(first);
    expect(other).not.toBe(first);
  });

  it('checks that it works, as somebody who opens it from another machine', async () => {
    expect((await ambar(['check'])).out).toContain('is not installed here yet');
    await install();
    const nobody = await ambar(['check']);
    expect(nobody.out).toContain('✗ nobody has created the first account');
    expect(nobody.code).toBe(1);

    await rm(join(fake, 'nobody'));
    const { out } = await ambar(['check']);
    expect(out).toContain('✓ it answers with HTTPS, and its certificate is good');
    expect(out).toContain('✓ postgres is running');
    expect(out).toContain('✓ the last copy is of 5 hours ago, and it was brought back');
    expect(out).toContain('✓ only its owner can read deploy/.env');
    expect(out).not.toContain('setup#code');
    const asked = (await calls()).findLast((call) => call.startsWith('curl '));
    expect(asked).toContain(`--cacert ${join(folder, 'deploy', 'authority', 'ca.crt')}`);
    expect(asked).toContain(`--connect-to siem.lan:${port}:127.0.0.1:${port}`);
    expect(asked).toContain(`https://siem.lan:${port}/api/health`);
    expect(asked).not.toContain('--insecure');
  });

  it('says that the last copy is not good, also when there is one of the night before', async () => {
    await install();
    await rm(join(fake, 'nobody'));
    await write('last', '20261225T080000Z\t29\ttrial\n');
    const { code, out } = await ambar(['check']);
    expect(code).toBe(1);
    expect(out).toContain('✗ the last copy is not good, and the page Health says why.');
    expect(out).toContain('The last good one is of 29 hours ago');
    expect(out).not.toContain('it was brought back');
  });

  it('waits for the first copy a day and a half, as the page Health does', async () => {
    await install();
    await rm(join(fake, 'nobody'));
    await write('last', '');
    const made = (hours: number) =>
      write('made', `${new Date(Date.now() - hours * 3_600_000).toISOString()}\n`);
    await made(1);
    const first = await ambar(['check']);
    expect(first.out).toContain('- there is no copy yet: the first one is taken by itself');
    expect(first.out).not.toContain('there is no good copy yet');
    await made(40);
    const later = await ambar(['check']);
    expect(later.out).toContain('✗ there is no good copy yet');
    expect(later.code).toBe(1);
  });

  it('says what does not work', async () => {
    await install();
    await rm(join(fake, 'nobody'));
    await write('id-of-postgres', 'running unhealthy');
    await write('id-of-server', 'exited unhealthy');
    await write('id-of-web', 'running starting');
    await write('answer', 'SSL certificate problem: certificate has expired');
    await write('status', '60');
    await write('last', '20261223T080000Z\t49\n');
    await chmod(join(folder, 'deploy', '.env'), 0o644);
    const { code, out } = await ambar(['check']);
    expect(code).toBe(1);
    expect(out).toContain('✗ the last good copy is of 49 hours ago');
    expect(out).toContain('✗ postgres runs, but it does not answer');
    expect(out).toContain('✗ server is not running: ./deploy/ambar compose logs server');
    expect(out).toContain('✗ web is still starting');
    expect(out).toContain('✓ proxy is running');
    expect(out).toContain('✗ its certificate is not good: SSL certificate problem');
    expect(out).toContain('✗ others can read deploy/.env');
  });

  describe('syslog', () => {
    /** The profiles with which it was started each time. */
    const profiles = async () =>
      (await readFile(join(fake, 'profiles'), 'utf8')).trimEnd().split('\n');
    /** Free over TCP and over UDP, most likely. */
    async function freePort(): Promise<string> {
      const free = await listenUdp();
      await free.close();
      return free.port;
    }

    it('is off until somebody turns it on, and then the collector has its own token', async () => {
      await install();
      expect((await settings())['SYSLOG_TOKEN']).toBeUndefined();
      const syslog = await freePort();
      const { code, out } = await ambar(['syslog', 'on', '--port', syslog]);
      expect(out).toContain(`Syslog is taken at siem.lan, port ${syslog}, over TCP and UDP`);
      expect(out).toContain('It is not encrypted');
      expect(out).not.toContain('Docker runs without root');
      expect(code).toBe(0);
      const { SYSLOG_TOKEN: token, SYSLOG_PORT: port, ...rest } = await settings();
      expect(token).toMatch(/^[0-9a-f]{64}$/);
      expect(port).toBe(syslog);
      expect(out).not.toContain(token);
      expect(await modeOf('.env')).toBe('600');
      expect(await profiles()).toEqual(['with ', 'with syslog']);
      // And the server takes both.
      const config = loadConfig({
        ...rest,
        SYSLOG_TOKEN: token,
        SYSLOG_PORT: port,
        DATABASE_URL: 'postgres://ambar@postgres/ambar',
        NODE_ENV: 'production',
      });
      expect(config.syslog).toEqual({ token, port: Number(syslog) });
      expect((await ambar(['check'])).out).toContain('✓ syslog is running');
    });

    it('goes on with its token when it is turned on again, or moved to another port', async () => {
      await install();
      const first = await listen();
      // Whoever has it is its own collector the second time, and somebody else at the beginning.
      expect((await ambar(['syslog', 'on', '--port', first.port])).out).toContain(
        `Another program uses the port ${first.port} for syslog`,
      );
      expect((await settings())['SYSLOG_TOKEN']).toBeUndefined();
      await first.close();
      await ambar(['syslog', 'on', '--port', first.port]);
      const { SYSLOG_TOKEN: token } = await settings();
      const own = createServer();
      await new Promise<void>((resolve) => own.listen(Number(first.port), '127.0.0.1', resolve));
      const again = await ambar(['syslog', 'on']);
      await new Promise<void>((resolve) => own.close(() => resolve()));
      expect(again.code).toBe(0);
      expect(await settings()).toMatchObject({ SYSLOG_TOKEN: token, SYSLOG_PORT: first.port });
      const other = await freePort();
      await ambar(['syslog', 'on', '--port', other]);
      expect(await settings()).toMatchObject({ SYSLOG_TOKEN: token, SYSLOG_PORT: other });
    });

    it('sees that a program has the port over UDP too', async () => {
      await install();
      const busy = await listenUdp();
      const { code, out } = await ambar(['syslog', 'on', '--port', busy.port]);
      await busy.close();
      expect(code).toBe(1);
      expect(out).toContain('./deploy/ambar syslog on --port 1514');
      expect((await settings())['SYSLOG_TOKEN']).toBeUndefined();
    });

    it('is turned off, and nothing listens any more', async () => {
      await install();
      expect((await ambar(['syslog', 'off'])).out).toContain('It is off already.');
      await ambar(['syslog', 'on', '--port', await freePort()]);
      const { code, out } = await ambar(['syslog', 'off']);
      expect(code).toBe(0);
      // The last thing that it says is what somebody asked for, and not the list of the check.
      expect(out.trim().split('\n').at(-1)).toMatch(/^Nothing of what the devices send is taken/);
      expect(
        (await calls()).filter((call) => call.endsWith(' rm --stop --force syslog')),
      ).toHaveLength(1);
      const { SYSLOG_TOKEN: token, SYSLOG_PORT: port, ...rest } = await settings();
      expect([token, port]).toEqual(['', '']);
      expect((await profiles()).at(-1)).toBe('with');
      const config = loadConfig({
        ...rest,
        SYSLOG_TOKEN: token,
        SYSLOG_PORT: port,
        DATABASE_URL: 'postgres://ambar@postgres/ambar',
        NODE_ENV: 'production',
      });
      expect(config.syslog).toEqual({ token: null, port: 514 });
      expect((await ambar(['check'])).out).not.toContain('syslog');
    });

    it('leaves with the rest when Ámbar is taken away, also when it is off (review)', async () => {
      // Docker Compose takes the volumes and the images of the services that are on. With the
      // collector off, the two commands of the guide left its volume, with the devices and their
      // last messages, and its image (seen with a real Docker).
      const named = Object.values(
        composeSchema.parse(
          parseYaml(await readFile(join(folder, 'deploy', 'compose.yml'), 'utf8')),
        ).services,
      ).flatMap((service) => service.profiles ?? []);
      expect(named).toEqual(['syslog']);
      /** With which profiles each command of Docker Compose was asked for. */
      const asked = async (command: string) =>
        (await readFile(join(fake, 'asked'), 'utf8'))
          .trimEnd()
          .split('\n')
          .filter((line) => line.includes(' --env-file ') && line.endsWith(` ${command}`))
          .map((line) => line.slice(1, line.indexOf(']')));

      await install();
      await ambar(['compose', 'down']);
      await ambar(['syslog', 'on', '--port', await freePort()]);
      await ambar(['syslog', 'off']);
      await ambar(['compose', 'down']);
      await ambar(['compose', 'down', '--volumes', '--rmi', 'local']);
      expect(await asked('down')).toEqual(['syslog', 'syslog']);
      expect(await asked('down --volumes --rmi local')).toEqual(['syslog']);
      // And nothing else turns on what somebody turned off.
      await ambar(['compose', 'ps']);
      await ambar(['compose', 'logs', 'down']);
      expect(await asked('ps')).toEqual(['']);
      expect(await asked('logs down')).toEqual(['']);
      expect((await profiles()).at(-1)).toBe('with');
    });

    it('says what a Docker without root hides', async () => {
      await install();
      await write('security', '[name=seccomp,profile=builtin name=rootless name=cgroupns]\n');
      const { out } = await ambar(['syslog', 'on', '--port', await freePort()]);
      expect(out).toContain('Docker runs without root here');
    });

    it.each([
      [[], 'It is ./deploy/ambar syslog on, or ./deploy/ambar syslog off'],
      [['maybe'], 'It is ./deploy/ambar syslog on, or ./deploy/ambar syslog off'],
      [['on', '--port'], '--port needs a value'],
      [['on', '--port', '70000'], 'from 1 to 65535'],
      [['on', '--host', 'x'], 'There is no option --host'],
      [['off', '--port', '514'], 'There is no option --port'],
    ])('says what is wrong with syslog %j, and changes nothing', async (args, says) => {
      await install();
      const before = await settings();
      const { code, out } = await ambar(['syslog', ...args]);
      expect(code).toBe(1);
      expect(out).toContain(says);
      expect(await settings()).toEqual(before);
    });

    it('needs an installation', async () => {
      const { code, out } = await ambar(['syslog', 'on']);
      expect(code).toBe(1);
      expect(out).toContain('Ámbar is not installed here yet');
    });
  });

  describe('the copies', () => {
    /** A folder with a copy of an installation, which had other secrets. */
    async function copied(
      name = '20261224T080000Z',
      migration = lastMigration,
      more = '',
    ): Promise<string> {
      const from = join(folder, 'usb');
      const copy = join(from, 'copies', name);
      const was = join(folder, 'was');
      await mkdir(join(was, 'authority'), { recursive: true });
      await mkdir(join(was, 'certificate'), { recursive: true });
      await mkdir(join(was, 'caddy'), { recursive: true });
      await mkdir(copy, { recursive: true });
      const text = `AMBAR_HOST=old.lan\nHTTPS_PORT=${port}\nCERTIFICATE=own-authority\nBACKUP_DIR=/of/before\nDATABASE_PASSWORD=of-before\nSESSION_SECRET=of-the-copy\n${more}`;
      await writeFile(join(was, '.env'), text);
      await writeFile(join(was, 'authority', 'ca.crt'), TEST_AUTHORITY);
      await writeFile(join(was, 'caddy', 'root.key'), 'its key');
      const tar = (file: string, ...what: string[]) =>
        execFileSync('tar', ['-cf', join(copy, file), '-C', was, ...what]);
      tar('settings.tar', '.env', 'authority/ca.crt');
      tar('certificates.tar', 'caddy');
      await writeFile(join(copy, 'migration'), `${migration}\n`);
      summed(copy);
      return from;
    }
    /** Writes down what the files of a copy are, as whoever takes it does, or whoever changes it. */
    const summed = (copy: string) =>
      execFileSync(
        'sh',
        ['-c', 'sha256sum settings.tar certificates.tar migration >files.sha256'],
        {
          cwd: copy,
        },
      );
    /** What was done with the containers, in its order. */
    const steps = async () =>
      (await calls()).flatMap((call) => {
        const [, step] = / (build|stop .*|up .*|run .*) *$/.exec(call.replace(' --pull', '')) ?? [];
        return step === undefined
          ? []
          : [step.replace(/ (--rm|--no-deps|--detach|--wait|-T)(?= |$)/g, '')];
      });

    it('takes one when it is asked to, and says so when it is not good', async () => {
      await install();
      await mkdir(join(copies(), 'copies', '20261225T080000Z'), { recursive: true });
      const taken = await ambar(['backup']);
      expect(taken.out).toContain('The copy of 2026-12-25 08:00 UTC is in');
      expect(taken.code).toBe(0);
      await write('bad-copy', '');
      const bad = await ambar(['backup']);
      expect(bad.out).toContain('There is no good copy');
      expect(bad.code).toBe(1);
    });

    it('takes one before a version that changes the database, and stops without it', async () => {
      await install();
      const copiesTaken = async () =>
        (await calls()).filter((call) => call.endsWith(' backup now')).length;
      await ambar(['apply']);
      expect(await copiesTaken()).toBe(0);

      await write('migration', '010_events-by-day\n');
      const { out } = await ambar(['apply']);
      expect(out).toContain('This version changes the database, so a copy goes first.');
      expect(await copiesTaken()).toBe(1);
      const [taken, up] = (await steps()).slice(-2);
      expect(taken).toBe('run backup now');
      expect(up).toMatch(/^up /);

      await write('bad-copy', '');
      const stopped = await ambar(['apply']);
      expect(stopped.code).toBe(1);
      expect(stopped.out).toContain('Without a good copy there is no way back.');
      expect((await steps()).at(-1)).toBe('run backup now');
      await ambar(['apply', '--without-copy']);
      expect((await steps()).at(-1)).toMatch(/^up /);
    });

    it('takes one before the change also when Ámbar was stopped to put the new version', async () => {
      await install();
      // "Stop it, bring the new version, start it." A database that is stopped does not say which
      // changes it has, and that was taken for a new installation: no copy, and not a word.
      await ambar(['compose', 'stop']);
      await newVersion();
      await write('stopped', '');
      await write('migration', '010_events-by-day\n');
      const { out, code } = await ambar(['apply']);
      expect(out).toContain('This version changes the database, so a copy goes first.');
      expect(code).toBe(0);
      expect((await steps()).slice(-4)).toEqual([
        'up postgres',
        'build',
        'run backup now',
        'up --wait-timeout 3600 --remove-orphans',
      ]);
    });

    it('does not start a version of before on a database that a newer one changed', async () => {
      await install();
      const before = (await steps()).length;
      // After `git checkout` of an older version, `apply` and not `restore`.
      await write('migration', '999_of-the-future\n');
      const { out, code } = await ambar(['apply']);
      expect(code).toBe(1);
      expect(out).toContain('was changed by a newer version of Ámbar');
      expect(out).toContain('999_of-the-future');
      expect(out).toContain('./deploy/ambar restore');
      // What runs, which is the newer one, is left as it is.
      expect((await steps()).slice(before)).toEqual([]);
    });

    it('does not mix those of two installations', async () => {
      const from = await copied();
      const { code, out } = await install('--copies', from);
      expect(code).toBe(1);
      expect(out).toContain('has the copies of an installation');
      expect(await exists('.env')).toBe(false);
    });

    it('brings one back in another machine, with its settings and its authority', async () => {
      const from = await copied();
      await copied('20261225T080000Z-trial');
      const { code, out } = await ambar(['restore', from]);
      expect(out).toContain('Everything is as it was on 2026-12-24 08:00 UTC.');
      expect(out).toContain('what was revoked or disabled since then works again');
      expect(code).toBe(0);
      expect(await settings()).toMatchObject({
        AMBAR_HOST: 'old.lan',
        SESSION_SECRET: 'of-the-copy',
        DATABASE_PASSWORD: 'of-before',
        // The next ones go next to it.
        BACKUP_DIR: from,
      });
      expect(await modeOf('.env')).toBe('600');
      expect(await readFile(join(fake, 'given'), 'latin1')).toContain('its key');
      expect((await readFile(join(fake, 'restored-from'), 'utf8')).trim()).toBe(from);
      expect((await steps()).slice(0, 5)).toEqual([
        'run proxy tar -C /data -x',
        'up postgres',
        'run backup restore 20261224T080000Z',
        'build',
        'up --wait-timeout 3600 --remove-orphans',
      ]);
    });

    it('leaves the devices sending where they sent, and in another machine as in the copy', async () => {
      const busy = await listen();
      const syslog = `SYSLOG_TOKEN=${'a'.repeat(64)}\nSYSLOG_PORT=${busy.port}\n`;
      const from = await copied(undefined, undefined, syslog);
      const stopped = await ambar(['restore', from]);
      expect(stopped.code).toBe(1);
      expect(stopped.out).toContain(`Another program uses the port ${busy.port} for syslog`);
      expect(await exists('.env')).toBe(false);
      await busy.close();
      expect((await ambar(['restore', from])).code).toBe(0);
      expect(await settings()).toMatchObject({
        SYSLOG_TOKEN: 'a'.repeat(64),
        SYSLOG_PORT: busy.port,
      });
      // This installation moved it to another port after the copy, and the devices with it.
      const other = await listenUdp();
      await other.close();
      await ambar(['syslog', 'on', '--port', other.port]);
      expect((await ambar(['restore', from, '--replace'])).code).toBe(0);
      expect((await settings())['SYSLOG_PORT']).toBe(other.port);
      // And one that has none does not begin to listen for a copy that had it.
      await ambar(['syslog', 'off']);
      expect((await ambar(['restore', from, '--replace'])).code).toBe(0);
      expect(await settings()).toMatchObject({ SYSLOG_TOKEN: '', SYSLOG_PORT: '' });
    });

    it('says that the archive of events is not in the copies, when there was one', async () => {
      // The copies have what the database had. In another machine the days that had left it are
      // not there, and until their folder is no other day leaves: the database grows.
      const archive = 'EVENT_ARCHIVE_DIR=/mnt/archive\n';
      const { code, out } = await ambar(['restore', await copied(undefined, undefined, archive)]);
      expect(code).toBe(0);
      expect(out).toContain('The archive of events is not in the copies.');
      expect(out).toContain('/mnt/archive, which has to be in this machine too');
      await uninstall();
      const without = await ambar(['restore', await copied()]);
      expect(without.code).toBe(0);
      expect(without.out).not.toContain('The archive of events');
    });

    it('puts one in the place of what there is only when somebody says so', async () => {
      await install();
      const before = await settings();
      const from = await copied();
      const asked = await ambar(['restore', from]);
      expect(asked.out).toContain('in the place of all that Ámbar has now');
      expect(asked.out).toContain('Nothing was changed. With --replace it does not ask.');
      expect(asked.code).toBe(1);
      expect(await settings()).toEqual(before);

      const { code } = await ambar(['restore', from, '--replace']);
      expect(code).toBe(0);
      expect(await settings()).toMatchObject({
        AMBAR_HOST: 'old.lan',
        SESSION_SECRET: 'of-the-copy',
        // The database that there is has its own.
        DATABASE_PASSWORD: before['DATABASE_PASSWORD'],
        BACKUP_DIR: copies(),
      });
      expect(await exists('.env.before-restore')).toBe(true);
      // Another one does not write over the settings of before the first (S58).
      expect((await ambar(['restore', from, '--replace'])).code).toBe(0);
      const kept = readdirSync(join(folder, 'deploy')).filter((file) =>
        file.startsWith('.env.before-restore'),
      );
      expect(kept).toHaveLength(2);
      const first = await readFile(join(folder, 'deploy', '.env.before-restore'), 'utf8');
      expect(first).toContain(`SESSION_SECRET=${before['SESSION_SECRET']}\n`);
      expect(first).not.toContain('of-the-copy');
      for (const file of kept) {
        expect((await stat(join(folder, 'deploy', file))).mode & 0o077, file).toBe(0);
      }
      // Nobody writes in the database meanwhile.
      const done = await steps();
      expect(done.indexOf('stop proxy web server backup')).toBeGreaterThan(0);
    });

    it('looks at the files of a copy before it changes anything of this machine', async () => {
      await install();
      const before = await settings();
      const from = await copied();
      const done = (await steps()).length;
      // A disk changed one of them. The settings and the certificates of the copy were put here
      // first, and only then did the container of the copies say that it was not whole.
      await writeFile(join(from, 'copies', '20261224T080000Z', 'certificates.tar'), 'another');
      const { code, out } = await ambar(['restore', from, '--replace']);
      expect(code).toBe(1);
      expect(out).toContain('certificates.tar: FAILED');
      expect(out).toContain('is not as it was written, and nothing was changed here');
      expect(await settings()).toEqual(before);
      expect(await exists('.env.before-restore')).toBe(false);
      // Nothing was stopped, and the proxy was given nothing.
      expect((await steps()).slice(done)).toEqual([]);
      expect(await exists(join('..', 'fake', 'given'))).toBe(false);
    });

    it('does not start with a database that could not be brought back', async () => {
      const from = await copied();
      await write('bad-copy', '');
      const { code, out } = await ambar(['restore', from]);
      expect(code).toBe(1);
      expect(out).toContain('The database is not whole');
      expect((await steps()).at(-1)).toBe('run backup restore 20261224T080000Z');
    });

    it('goes back to the last copy that this version can read, and says that there are newer ones', async () => {
      // To go back to the version of before, the guide says `restore` after the checkout. With a
      // night in between, the last copy is one that the newer version took.
      const from = await copied('20261223T080000Z');
      await copied('20261224T080000Z', '999_of-the-future');
      const { code, out } = await ambar(['restore', from]);
      expect(out).toContain('There are newer copies, which a newer version of Ámbar took');
      expect(out).toContain('Everything is as it was on 2026-12-23 08:00 UTC.');
      expect(code).toBe(0);
      expect(await steps()).toContain('run backup restore 20261223T080000Z');
      // Asked for by its name, the other one is refused, and it says which one can be read.
      const asked = await ambar(['restore', from, '--copy', '20261224T080000Z']);
      expect(asked.code).toBe(1);
      expect(asked.out).toContain('is of a newer version of Ámbar');
      expect(asked.out).toContain('./deploy/ambar restore --copy 20261223T080000Z');
    });

    it.each([['a copy of a newer version', '999_of-the-future', 'is of a newer version of Ámbar']])(
      'does not bring %s',
      async (_what, migration, says) => {
        const { code, out } = await ambar(['restore', await copied(undefined, migration)]);
        expect(code).toBe(1);
        expect(out).toContain(says);
        expect(await exists('.env')).toBe(false);
      },
    );

    it.each([
      ['another file of this folder', 'ambar'],
      ['a file that is out of its folder', 'authority/../compose.yml'],
      ['a link', 'certificate/key.pem'],
    ])('does not bring one whose settings have %s', async (_what, odd) => {
      // Whoever can write in the folder of the copies would choose what root runs.
      const from = await copied();
      const evil = join(folder, 'evil');
      await mkdir(join(evil, 'authority'), { recursive: true });
      await mkdir(join(evil, 'certificate'), { recursive: true });
      await writeFile(join(evil, '.env'), 'AMBAR_HOST=evil.lan\n');
      await writeFile(join(evil, 'ambar'), '#!/bin/sh\necho evil\n');
      await writeFile(join(evil, 'compose.yml'), 'services: {}\n');
      await symlink('/etc/passwd', join(evil, 'certificate', 'key.pem'));
      const settingsOfCopy = join(from, 'copies', '20261224T080000Z', 'settings.tar');
      execFileSync('tar', ['-P', '-cf', settingsOfCopy, '-C', evil, '.env', odd]);
      summed(join(from, 'copies', '20261224T080000Z'));
      const { code, out } = await ambar(['restore', from]);
      expect(out).toContain('has something that Ámbar did not put there');
      expect(code).toBe(1);
      expect(await exists('.env')).toBe(false);
      expect(await readFile(join(folder, 'deploy', 'ambar'), 'utf8')).not.toContain('evil');
    });

    it('takes from its settings only what Ámbar knows', async () => {
      await install();
      const own = await settings();
      const from = await copied();
      const was = join(folder, 'was');
      const settingsOfCopy = join(from, 'copies', '20261224T080000Z', 'settings.tar');
      const withSettings = async (text: string) => {
        await writeFile(join(was, '.env'), text);
        execFileSync('tar', ['-cf', settingsOfCopy, '-C', was, '.env']);
        summed(join(from, 'copies', '20261224T080000Z'));
        const { out } = await ambar(['restore', from, '--replace'], undefined, {
          AMBAR_LANGUAGE: 'es',
        });
        return { out, text: await readFile(join(folder, 'deploy', '.env'), 'utf8') };
      };
      // All that the installer writes, and what somebody can add to it.
      const text = await readFile(join(folder, 'deploy', '.env'), 'utf8');
      const added = `${text}SIGN_IN_NAME="Our provider"\nLOG_LEVEL='debug'\n`;
      const whole = await withSettings(added);
      expect(whole.out).not.toContain('se dejó fuera');
      expect(whole.text).toBe(added);
      expect(await settings()).toMatchObject(own);

      // Node runs what NODE_OPTIONS says, so whoever can write in that folder would run it.
      const evil = [
        'NODE_OPTIONS=--import=data:text/javascript,evil()',
        '  NODE_OPTIONS=evil',
        'export NODE_OPTIONS=evil',
        'NODE_OPTIONS: evil',
        'SIGN_IN_NAME="a',
        '#" NODE_OPTIONS=evil',
        'LOG_LEVEL="a" NODE_OPTIONS=evil',
        "LOG_LEVEL='a' NODE_OPTIONS=evil",
        '\u001b[2Jevil=1',
      ];
      const { out, text: left } = await withSettings(`${evil.join('\n')}\n${text}`);
      expect(out).toContain('tenían algo que no es de Ámbar, y se dejó fuera: NODE_OPTIONS,');
      expect(out).not.toContain('\u001b[2J');
      // What is left of it is a comment.
      expect(left).toBe(`#" NODE_OPTIONS=evil\n${text}`);
    });

    it('says what is missing to bring one back', async () => {
      expect((await ambar(['restore'])).out).toContain('Say where the copies are');
      expect((await ambar(['restore', '/nowhere'])).out).toContain('Say where the copies are');
      const from = await copied();
      const other = await ambar(['restore', from, '--copy', '20200101T000000Z']);
      expect(other.out).toContain('There is no copy 20200101T000000Z');
      await rename(join(from, 'copies'), join(from, 'other'));
      expect((await ambar(['restore', from])).out).toContain('There is no copy');
      expect(await exists('.env')).toBe(false);
    });
  });

  it('passes the rest to the command of the accounts and to Docker Compose', async () => {
    await install();
    await ambar(['accounts', 'temporary-password', 'ana torres']);
    expect((await calls()).at(-1)).toMatch(
      / exec server node packages\/server\/dist\/auth\/cli\/accounts\.js temporary-password ana torres$/,
    );
    await ambar(['compose', 'logs', 'server']);
    expect((await calls()).at(-1)).toMatch(/--file \S+\/deploy\/compose\.yml .* logs server$/);
  });
});
