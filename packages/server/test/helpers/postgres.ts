/**
 * A PostgreSQL of its own, for a test that runs its programs too. `pg_restore` of a newer version
 * writes what the server of `DATABASE_URL` may not know, so the server has to be of the version of
 * the programs, as it is in the containers.
 */
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, readdirSync } from 'node:fs';
import { mkdir } from 'node:fs/promises';
import { createServer, type AddressInfo } from 'node:net';
import { join } from 'node:path';
import { promisify } from 'node:util';

const run = promisify(execFile);
const VERSIONS = '/usr/lib/postgresql';

/** The folder of POSTGRES_BIN, or that of the newest one in this machine, if there is any. */
export const POSTGRES_BIN: string | undefined =
  process.env.POSTGRES_BIN ??
  (existsSync(VERSIONS)
    ? readdirSync(VERSIONS)
        .toSorted((a, b) => Number(a) - Number(b))
        .map((version) => join(VERSIONS, version, 'bin'))
        .findLast((bin) => existsSync(join(bin, 'initdb')))
    : undefined);

async function freePort(): Promise<number> {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;
  server.close();
  await once(server, 'close');
  return port;
}

export interface OwnPostgres {
  /** Of its database `postgres`, as a superuser and without a password. */
  readonly url: URL;
  stop(): Promise<void>;
}

/** Starts one in a new folder inside of `folder`, where its user has to be able to get. */
export async function startPostgres(folder: string): Promise<OwnPostgres> {
  const data = join(folder, 'postgres');
  await mkdir(data);
  // It does not run as root.
  const isRoot = process.getuid?.() === 0;
  if (isRoot) await run('chown', ['postgres:postgres', data]);
  const program = (name: string, args: string[]) => {
    const command = [join(POSTGRES_BIN ?? '', name), `--pgdata=${data}`, ...args];
    return isRoot
      ? run('setpriv', ['--reuid=postgres', '--regid=postgres', '--init-groups', ...command])
      : run(command[0] ?? '', command.slice(1));
  };
  await program('initdb', [
    '--username=centinela',
    '--auth=trust',
    '--encoding=UTF8',
    '--locale=C',
    '--no-sync',
  ]);
  const port = await freePort();
  const settings = `-p ${port} -c listen_addresses=127.0.0.1 -c unix_socket_directories='' -c fsync=off`;
  await program('pg_ctl', [`--log=${data}/log`, '--wait', '--silent', '-o', settings, 'start']);
  return {
    url: new URL(`postgres://centinela@127.0.0.1:${port}/postgres`),
    async stop() {
      await program('pg_ctl', ['--mode=immediate', '--wait', '--silent', 'stop']);
    },
  };
}
