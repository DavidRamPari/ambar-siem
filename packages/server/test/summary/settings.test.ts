/** With which AI the summaries are written (S37), as the environment says it. */
import { describe, expect, it } from 'vitest';
import { ConfigError, loadConfig } from '../../src/config.js';
import { isInside, readSummaries } from '../../src/summary/settings.js';

const OUTSIDE = { AI_URL: 'https://api.example.com/v1', AI_MODEL: 'big-1', AI_KEY: 'sk-abc' };
const INSIDE = { AI_URL: 'http://10.0.0.5:11434/v1/', AI_MODEL: 'small:8b' };

describe('readSummaries', () => {
  it('is nobody until somebody says who, in every environment', () => {
    expect(readSummaries({})).toEqual({ settings: null, problems: [] });
    expect(loadConfig({ NODE_ENV: 'development' }).summaries).toBeNull();
    // A line that is left empty in `.env` says nothing.
    expect(loadConfig({ AI_URL: '', AI_MODEL: ' ', AI_KEY: '' }).summaries).toBeNull();
  });

  it('takes a service of the Internet, with its key', () => {
    expect(readSummaries(OUTSIDE)).toEqual({
      problems: [],
      settings: {
        url: 'https://api.example.com/v1',
        model: 'big-1',
        key: 'sk-abc',
        writer: { host: 'api.example.com', model: 'big-1', inside: false },
      },
    });
  });

  it('takes a model of the own network without a key, also over http', () => {
    expect(readSummaries(INSIDE).settings).toEqual({
      url: 'http://10.0.0.5:11434/v1',
      model: 'small:8b',
      key: null,
      writer: { host: '10.0.0.5:11434', model: 'small:8b', inside: true },
    });
    expect(readSummaries({ ...INSIDE, AI_KEY: 'local' }).settings?.key).toBe('local');
  });

  it.each([
    ['a service of the Internet without a key', { ...OUTSIDE, AI_KEY: undefined }, 'AI_KEY'],
    ['http over the Internet', { ...OUTSIDE, AI_URL: 'http://api.example.com/v1' }, 'AI_URL'],
    ['a public address over http', { ...INSIDE, AI_URL: 'http://8.8.8.8/v1' }, 'AI_URL'],
    ['a password in the address', { ...OUTSIDE, AI_URL: 'https://a:b@api.example.com' }, 'AI_URL'],
    ['a key in the address', { ...OUTSIDE, AI_URL: 'https://api.example.com/v1?key=1' }, 'AI_URL'],
    ['what is not an address', { ...OUTSIDE, AI_URL: 'api.example.com' }, 'AI_URL'],
    ['another protocol', { ...INSIDE, AI_URL: 'file:///etc/passwd' }, 'AI_URL'],
    ['no address', { ...OUTSIDE, AI_URL: undefined }, 'AI_URL'],
    ['no model', { ...OUTSIDE, AI_MODEL: undefined }, 'AI_MODEL'],
    ['a model in two words', { ...OUTSIDE, AI_MODEL: 'big one' }, 'AI_MODEL'],
    ['a key with a line break', { ...OUTSIDE, AI_KEY: 'sk\r\nX-Other: 1' }, 'AI_KEY'],
  ])('does not start with %s, and says which variable it is', (_what, env, name) => {
    const { settings, problems } = readSummaries(env);
    expect(settings).toBeNull();
    expect(problems.map(([variable]) => variable)).toEqual([name]);
    const started = () => loadConfig(env);
    expect(started).toThrow(ConfigError);
    expect(started).toThrow(new RegExp(`${name}: `));
    // What is wrong is told without the key.
    expect(started).not.toThrow(/sk-abc/);
  });
});

describe('isInside', () => {
  it.each([
    'localhost',
    'ollama',
    'gpu.lan',
    'gpu.local',
    'host.docker.internal',
    'box.home.arpa',
    '127.0.0.1',
    '192.168.1.20',
    '100.64.3.2',
    '[::1]',
    '[fd12:3456::1]',
  ])('%s is of the own network', (host) => expect(isInside(host)).toBe(true));

  it.each(['api.example.com', '8.8.8.8', '[2606:4700::1111]', '203.0.113.7', 'local.example.com'])(
    '%s is not',
    (host) => expect(isInside(host)).toBe(false),
  );
});
