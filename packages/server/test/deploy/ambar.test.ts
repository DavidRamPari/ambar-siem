/**
 * `deploy/ambar` (S43): what it asks for, what it writes and what it says, with a Docker that
 * only writes down what it was told. That the containers work is seen with real ones
 * (docs/decisions/S43.md).
 */
import { execFile } from 'node:child_process';
import { chmod, cp, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { loadConfig } from '../../src/config.js';
import { repoRoot } from '../../src/paths.js';
import { TEST_AUTHORITY, TEST_AUTHORITY_FINGERPRINT } from '../helpers/certificates.js';

const FAKE_DOCKER = `#!/bin/bash
printf '%s\\n' "$*" >> "$FAKE/calls"
case "$*" in
  *' up --detach '*) echo "$PROXY_CONFIGURATION" >> "$FAKE/proxies" ;;
  'info --format'*) echo "$FAKE" ;;
  'volume inspect ambar_database') [ -e "$FAKE/database" ] ;;
  *' exec -T proxy cat '*) cat "$FAKE/root.crt" ;;
  *' exec -T server node -e '*) [ -e "$FAKE/nobody" ] ;;
  *' ps --all --quiet '*) echo "id-of-\${@: -1}" ;;
  'inspect --format '*) cat "$FAKE/\${@: -1}" 2>/dev/null || echo 'running healthy' ;;
  *' build --pull') [ ! -e "$FAKE/broken" ] ;;
esac
`;
const FAKE_CURL = `#!/bin/bash
printf 'curl %s\\n' "$*" >> "$FAKE/calls"
cat "$FAKE/answer"
exit "$(cat "$FAKE/status" 2>/dev/null || echo 0)"
`;
const KEY = '-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----\n';

const composeSchema = z.object({
  services: z.record(
    z.string(),
    z.object({
      ports: z.array(z.string()).optional(),
      environment: z.record(z.string(), z.string()).optional(),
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
    await cp(join(folder, 'deploy', 'caddy'), fake, { recursive: true });
    await write('docker', FAKE_DOCKER, 0o755);
    await write('curl', FAKE_CURL, 0o755);
    await write('calls', '');
    await write('nobody', '');
    await write('root.crt', TEST_AUTHORITY);
    await write('answer', '{"status":"ok","db":"ok"}');
  });
  afterEach(() => rm(folder, { recursive: true, force: true }));

  async function write(name: string, text: string, mode = 0o644): Promise<string> {
    const path = join(fake, name);
    await writeFile(path, text);
    await chmod(path, mode);
    return path;
  }

  /** Runs it with nobody at the keyboard. */
  function ambar(args: readonly string[], language = 'en_US.UTF-8') {
    return new Promise<{ code: number; out: string }>((resolve) => {
      const env = { PATH: `${fake}:/usr/bin:/bin`, LANG: language, FAKE: fake, HOME: folder };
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
    ambar(['install', '--host', 'siem.lan', '--port', port, ...args]);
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
    });
    expect(out).toContain(`https://siem.lan:${port}/setup#code=${written['SETUP_CODE']}`);
    expect(await modeOf('.env')).toBe('600');
    // No other secret is on the screen, where somebody could take a picture of it.
    for (const name of ['DATABASE_PASSWORD', 'SESSION_SECRET', 'INGEST_TOKEN']) {
      expect(written[name]).toMatch(/^[0-9a-f]{64}$/);
      expect(out).not.toContain(written[name]);
    }
    expect(out).not.toContain(written['CONNECTOR_SECRET_KEY']);
    const [build, up] = (await calls()).filter((call) => / (build|up) /.test(call));
    expect(build).toMatch(/--env-file \S+\/deploy\/\.env build --pull$/);
    expect(up).toContain(' up --detach --wait ');
    // Everybody can read the certificate of the authority: the server gives it to the hosts.
    const authority = await readFile(join(folder, 'deploy', 'authority', 'ca.crt'), 'utf8');
    expect(authority).toBe(TEST_AUTHORITY);
    expect(await modeOf('authority/ca.crt')).toBe('644');
    expect(out).toContain(TEST_AUTHORITY_FINGERPRINT);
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
    // Only the proxy listens outside, and the database has no way out.
    expect(Object.entries(services).filter(([, { ports }]) => ports)).toHaveLength(1);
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
    await rm(join(folder, 'deploy', '.env'));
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
    const { out } = await ambar(['install', '--host', '10.0.0.5', '--port', port], 'es_PE.UTF-8');
    expect(out).toContain('Crea tu cuenta en este enlace.');
    expect(out).toContain(`https://10.0.0.5:${port}/setup#code=`);
    expect((await ambar([], 'es_PE.UTF-8')).out).toMatch(/^Uso:/);
    expect((await ambar(['--help'])).out).toMatch(/^Usage:/);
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
  ])('says what is wrong with %j, and writes nothing', async (args, says) => {
    const { code, out } = await install(...args);
    expect(code).toBe(1);
    expect(out).toContain(says);
    expect(await exists('.env')).toBe(false);
    expect((await calls()).filter((call) => / (build|up) /.test(call))).toEqual([]);
  });

  it('asks for a certificate that everybody knows only when it is told to', async () => {
    const named = await ambar(['install', '--host', 'SIEM.example.com', '--port', port]);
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

    await rm(join(folder, 'deploy', '.env'));
    await install(...files);
    expect((await settings())['HTTPS_CA_FILE']).toBe('');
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
      expect(out).toContain(`Another program uses the port ${other.port}`);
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
    expect(out).toContain('✓ only its owner can read deploy/.env');
    expect(out).not.toContain('setup#code');
    const asked = (await calls()).findLast((call) => call.startsWith('curl '));
    expect(asked).toContain(`--cacert ${join(folder, 'deploy', 'authority', 'ca.crt')}`);
    expect(asked).toContain(`--connect-to siem.lan:${port}:127.0.0.1:${port}`);
    expect(asked).toContain(`https://siem.lan:${port}/api/health`);
    expect(asked).not.toContain('--insecure');
  });

  it('says what does not work', async () => {
    await install();
    await rm(join(fake, 'nobody'));
    await write('id-of-postgres', 'running unhealthy');
    await write('id-of-server', 'exited unhealthy');
    await write('id-of-web', 'running starting');
    await write('answer', 'SSL certificate problem: certificate has expired');
    await write('status', '60');
    await chmod(join(folder, 'deploy', '.env'), 0o644);
    const { code, out } = await ambar(['check']);
    expect(code).toBe(1);
    expect(out).toContain('✗ postgres runs, but it does not answer');
    expect(out).toContain('✗ server is not running: ./deploy/ambar compose logs server');
    expect(out).toContain('✗ web is still starting');
    expect(out).toContain('✓ proxy is running');
    expect(out).toContain('✗ its certificate is not good: SSL certificate problem');
    expect(out).toContain('✗ others can read deploy/.env');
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
