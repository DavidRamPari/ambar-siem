/**
 * With which AI the summaries of the cases are written (S37, ARCHITECTURE §7.8), as the
 * environment says it. It is not in the dashboard: whether something of a case can leave the
 * network is for whoever has the machine, and not for whoever has a session.
 */
import type { SummaryWriter } from '@centinela/shared';
import ipaddr from 'ipaddr.js';
import { networkOf } from '../context/addresses.js';

export interface SummarySettings {
  /** Where the API begins, such as `https://api.example.com/v1`, without a slash at the end. */
  url: string;
  model: string;
  /** Null for a service of the own network that asks for none. */
  key: string | null;
  writer: SummaryWriter;
}

export interface SummaryEnv {
  AI_URL?: string | undefined;
  AI_MODEL?: string | undefined;
  AI_KEY?: string | undefined;
}

const MAX_MODEL_LENGTH = 200;
/** What a model is called, and what goes in a header: letters without spaces between them. */
const PRINTABLE = /^[\x21-\x7e]+$/;

const OWN_NETWORKS: ReadonlySet<string> = new Set(['private', 'loopback', 'link-local', 'carrier']);
/** Names that nobody can have on the Internet (RFC 6761, RFC 8375, and those of ICANN). */
const OWN_NAMES = ['.localhost', '.local', '.internal', '.home.arpa', '.lan'];

/** Whether a host is one of the own network, by its address or by how it is called. */
export function isInside(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (ipaddr.isValid(host)) return OWN_NETWORKS.has(networkOf(host));
  return !host.includes('.') || OWN_NAMES.some((name) => host.endsWith(name));
}

type Problem = readonly [name: keyof SummaryEnv, message: string];

/** Null when nothing of it is there; what is wrong with it, by the name of the variable. */
export function readSummaries(env: SummaryEnv): {
  settings: SummarySettings | null;
  problems: Problem[];
} {
  const { AI_URL: address, AI_MODEL: model, AI_KEY: key } = env;
  if (address === undefined && model === undefined && key === undefined) {
    return { settings: null, problems: [] };
  }
  const problems: Problem[] = [];
  if (address === undefined) problems.push(['AI_URL', 'is needed with AI_MODEL and AI_KEY']);
  if (model === undefined) problems.push(['AI_MODEL', 'is needed: which model writes them']);
  else if (model.length > MAX_MODEL_LENGTH || !PRINTABLE.test(model)) {
    problems.push(['AI_MODEL', 'must be the name of a model, without spaces']);
  }
  if (key !== undefined && !PRINTABLE.test(key)) {
    problems.push(['AI_KEY', 'must be a key, without spaces']);
  }

  const url = address !== undefined && URL.canParse(address) ? new URL(address) : undefined;
  const inside = url !== undefined && isInside(url.hostname);
  const plain =
    url !== undefined &&
    `${url.username}${url.password}${url.search}${url.hash}` === '' &&
    (url.protocol === 'https:' || (url.protocol === 'http:' && inside));
  if (address !== undefined && !plain) {
    problems.push([
      'AI_URL',
      'must be as https://api.example.com/v1; http is only for an address of this network',
    ]);
  } else if (url !== undefined && !inside && key === undefined) {
    problems.push(['AI_KEY', 'is needed for a service that is not in this network']);
  }
  if (problems.length > 0 || url === undefined || model === undefined) {
    return { settings: null, problems };
  }
  return {
    problems,
    settings: {
      url: url.href.replace(/(?<!\/)\/+$/, ''),
      model,
      key: key ?? null,
      writer: { host: url.host, model, inside },
    },
  };
}
