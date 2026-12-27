/**
 * What RouterOS says in its messages (ARCHITECTURE §4.10). They are sentences and not pairs, and
 * their forms are the ones that MikroTik documents and the ones that attacked routers left.
 *
 * Whoever tries a name chooses what is written in its place, so each form is read from its end,
 * where the router writes the address: `login failure for user a from 192.0.2.1 via ssh from
 * 198.51.100.7 via ssh` is of 198.51.100.7. When the topics are there they have to be the ones of
 * the form: the name that a computer gives to get its address by DHCP is in a message too.
 *
 * Every pattern is anchored at both ends and has no nested quantifiers.
 */
import type { EventCategory, FieldValue, Outcome } from '@centinela/shared';

export interface MikrotikMessage {
  action: string;
  category: EventCategory;
  outcome: Outcome;
  user?: string | undefined;
  /** Where it came from, as it is written: an address, or a MAC from the same network. */
  source?: string | undefined;
  sourcePort?: string | undefined;
  fields: Record<string, FieldValue | undefined>;
}

/** An entry has some topics and one of these, `system,error,critical`. */
const LEVELS: readonly string[] = [
  'critical',
  'error',
  'warning',
  'info',
  'debug',
  'packet',
  'raw',
];
const TOPICS = /^([a-z][a-z0-9-]{0,31}(?:,[a-z][a-z0-9-]{0,31}){1,9}) (.*)$/s;

/** The topics of an entry, when they are there, and what it says. */
export function splitTopics(text: string): { topics: readonly string[]; message: string } {
  const [, list = '', message = ''] = TOPICS.exec(text) ?? [];
  const topics = list.split(',');
  return topics.some((topic) => LEVELS.includes(topic))
    ? { topics, message: message.trim() }
    : { topics: [], message: text.trim() };
}

/** The worst of its levels. */
export const levelOf = (topics: readonly string[]): string | undefined =>
  LEVELS.find((level) => topics.includes(level));

// ---- the administration ------------------------------------------------------------------------

const LOGIN_FAILURE = /^login failure for user (.*) from (\S{1,64}) via (\S{1,32})$/s;
const LOGIN_FAILURE_LOCAL = /^login failure for user (.*) via (\S{1,32})$/s;
const LOGGED = /^user (.*) logged (in|out) from (\S{1,64}) via (\S{1,32})$/s;
const LOGGED_LOCAL = /^user (.*) logged (in|out) via (\S{1,32})$/s;

function administration(message: string): MikrotikMessage | undefined {
  const failed = LOGIN_FAILURE.exec(message);
  if (failed !== null) {
    const [, user, source, service] = failed;
    return adminLogin('failure', user, source, service);
  }
  const failedHere = LOGIN_FAILURE_LOCAL.exec(message);
  if (failedHere !== null) return adminLogin('failure', failedHere[1], undefined, failedHere[2]);
  const logged = LOGGED.exec(message);
  const here = logged === null ? LOGGED_LOCAL.exec(message) : null;
  const [, user, way] = logged ?? here ?? [];
  if (way === undefined) return undefined;
  const source = logged?.[3];
  const service = logged?.[4] ?? here?.[3];
  if (way === 'in') return adminLogin('success', user, source, service);
  return {
    action: 'admin_logout',
    category: 'session',
    outcome: 'success',
    user,
    source,
    fields: { 'mikrotik.service': service },
  };
}

const adminLogin = (
  outcome: Outcome,
  user: string | undefined,
  source: string | undefined,
  service: string | undefined,
): MikrotikMessage => ({
  action: 'admin_login',
  category: 'authentication',
  outcome,
  user,
  source,
  fields: { 'mikrotik.service': service },
});

// ---- the VPN -----------------------------------------------------------------------------------

/** What opens a tunnel from outside. `pppoe` is how a provider gives its customers their line. */
const TUNNELS: readonly string[] = ['l2tp', 'pptp', 'sstp', 'ovpn'];

const PPP_IN = /^(.*) logged in, (\S{1,64})(?: from (\S{1,64}))?$/s;
const PPP_OUT = /^(.*) logged out, \d{1,12}(?: \d{1,20}){0,8}(?: from (\S{1,64}))?$/s;
const PPP_FAILED = /^(?:<[^<>]{0,64}>: ?)?user (.*) authentication failed$/s;

function pointToPoint(topics: readonly string[], message: string): MikrotikMessage | undefined {
  const tunnel = topics.find((topic) => TUNNELS.includes(topic));
  const fields = (address?: string) => ({
    'mikrotik.tunnel': tunnel ?? topics.find((topic) => topic === 'pppoe'),
    'client.address': address,
  });
  const said = (vpn: string, other: string) => (tunnel === undefined ? other : vpn);

  const failed = PPP_FAILED.exec(message);
  if (failed !== null) {
    return {
      action: said('vpn_login', 'ppp_login'),
      category: 'authentication',
      outcome: 'failure',
      user: failed[1],
      fields: fields(),
    };
  }
  const opened = PPP_IN.exec(message);
  if (opened !== null) {
    return {
      action: said('vpn_tunnel_up', 'ppp_login'),
      category: 'authentication',
      outcome: 'success',
      user: opened[1],
      source: opened[3],
      fields: fields(opened[2]),
    };
  }
  const closed = PPP_OUT.exec(message);
  if (closed === null) return undefined;
  return {
    action: said('vpn_tunnel_down', 'ppp_logout'),
    category: 'session',
    outcome: 'success',
    user: closed[1],
    source: closed[2],
    fields: fields(),
  };
}

// ---- the configuration -------------------------------------------------------------------------

/**
 * `user ops added by ssh:admin@192.0.2.7 (/user add name=ops ...)`: what was done, by whom and,
 * in the newer versions, the command. An older one says `new script scheduled by admin`.
 */
const CHANGE = /^(.{1,512}?) by ([^\s()]{1,300})(?: \((.*)\))?$/s;
const DONE = /\b(?:added|changed|removed|moved|scheduled|enabled|disabled)\b/;
/** `ssh:admin@192.0.2.7`, `scheduler:nightly` or `admin`. A name can have an `@`. */
const WHO = /^(?:([a-z][a-z0-9-]{0,31}):)?(.*?)(?:@([0-9A-Fa-f.:]{2,45}))?$/s;
/** Of these the name is of a task of the router, and not of a person. */
const TASKS: readonly string[] = ['scheduler', 'script', 'netwatch'];

/** When it starts, RouterOS looks in itself for what the known attacks leave, and takes it out. */
const FLAGGED = 'configuration flagged,';

function configuration(message: string): MikrotikMessage | undefined {
  if (message.startsWith(FLAGGED)) {
    return {
      action: 'config_flagged',
      category: 'configuration',
      outcome: 'unknown',
      fields: {},
    };
  }
  const [, change = '', by = '', command] = CHANGE.exec(message) ?? [];
  if (!DONE.test(change)) return undefined;
  const [, service, name, source] = WHO.exec(by) ?? [];
  const task = service !== undefined && TASKS.includes(service);
  return {
    action: 'config_change',
    category: 'configuration',
    outcome: 'success',
    user: task ? undefined : name,
    source,
    fields: {
      'mikrotik.change': change,
      'mikrotik.command': command,
      'mikrotik.service': service,
      'mikrotik.task': task ? name : undefined,
    },
  };
}

// ---- what goes through -------------------------------------------------------------------------

/**
 * `drop input: in:ether1 out:(unknown 0), connection-state:new src-mac 00:00:5e:00:53:01, proto
 * TCP (SYN), 198.51.100.7:59388->192.0.2.10:23, len 40`. What is before the chain is the prefix
 * that whoever wrote the rule gave it: RouterOS does not say what the rule did.
 */
const PACKET = /^(?:(.{0,128}) )?(\S{1,64}): in:(.{1,80}?) out:(.{1,80}?), (.*)$/s;
const FLOW = /(?:^|, )(\S{1,64})->(\S{1,64}?)(?:, |$)/;
/** `192.0.2.7:443` or `[2001:db8::7]:443`; the port is missing in ICMP. */
const ENDPOINT =
  /^(?:\[([0-9A-Fa-f:.]{2,45})\]|(\d{1,3}(?:\.\d{1,3}){3})|([0-9A-Fa-f:]{2,45}))(?::(\d{1,5}))?$/;

function endpoint(text: string | undefined): {
  address?: string | undefined;
  port?: string | undefined;
} {
  const [, bracketed, four, six, port] = ENDPOINT.exec(text ?? '') ?? [];
  return { address: bracketed ?? four ?? six, port };
}

function packet(message: string): MikrotikMessage | undefined {
  const [, prefix, chain, from, to, rest = ''] = PACKET.exec(message) ?? [];
  const protocol = /\bproto ([A-Za-z0-9-]{1,32})/.exec(rest)?.[1];
  if (chain === undefined || protocol === undefined) return undefined;
  const [, source, destination] = FLOW.exec(rest) ?? [];
  const by = endpoint(source);
  const reached = endpoint(destination);
  return {
    action: 'firewall_traffic',
    category: 'network',
    outcome: 'unknown',
    source: by.address,
    sourcePort: by.port,
    fields: {
      'mikrotik.chain': chain,
      'mikrotik.prefix': prefix,
      'mikrotik.connection_state': /\bconnection-state:([a-z,-]{1,64})/.exec(rest)?.[1],
      'mikrotik.in': from,
      'mikrotik.out': to,
      'source.mac': /\bsrc-mac ([0-9A-Fa-f:]{17})\b/.exec(rest)?.[1],
      'network.transport': protocol.toLowerCase(),
      'destination.address': reached.address,
      'destination.port': reached.port,
    },
  };
}

/** Somebody at the door of the VPN, before any name. The line of who fails has no address. */
const KNOCK =
  /^(?:: )?(?:first L2TP UDP packet received|TCP connection established|connection established) from ([0-9A-Fa-f.:]{2,45})(?:, port: (\d{1,5}) to \S{1,64})?$/;

function knock(message: string): MikrotikMessage | undefined {
  const [, source, sourcePort] = KNOCK.exec(message) ?? [];
  if (source === undefined) return undefined;
  return {
    action: 'vpn_connection',
    category: 'network',
    outcome: 'unknown',
    source,
    sourcePort,
    fields: {},
  };
}

/** What a message says; everything that has no meaning for a rule is an event of the router. */
export function readMessage(topics: readonly string[], message: string): MikrotikMessage {
  const about = (topic: string) => topics.length === 0 || topics.includes(topic);
  return (
    (about('system') ? (administration(message) ?? configuration(message)) : undefined) ??
    (about('ppp') ? pointToPoint(topics, message) : undefined) ??
    (about('firewall') ? packet(message) : undefined) ??
    (TUNNELS.some(about) ? knock(message) : undefined) ?? {
      action: 'router_event',
      category: 'other',
      outcome: 'unknown',
      fields: {},
    }
  );
}
