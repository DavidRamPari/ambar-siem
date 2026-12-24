/** What a list calls dangerous, written in one way (S27, ARCHITECTURE §5.13). */
import { describe, expect, it } from 'vitest';
import { firstOf, readDomain, readHash, readIndicator } from '../../src/indicators/read-value.js';

const address = (value: string) => ({ kind: 'address', value });
const domain = (value: string) => ({ kind: 'domain', value });
const file = (value: string) => ({ kind: 'file', value });

describe('an entry of a list', () => {
  it.each([
    ['81.2.69.142', address('81.2.69.142')],
    ['  81.2.69.142  ', address('81.2.69.142')],
    ['81.2.69.142/32', address('81.2.69.142')],
    ['81.2.69.142/24', address('81.2.69.0/24')],
    ['81.2.69.142:4444', address('81.2.69.142')],
    ['81[.]2[.]69[.]142', address('81.2.69.142')],
    ['2A02:6B8:0:0:0:0:0:1', address('2a02:6b8::1')],
    ['[2a02:6b8::1]:443', address('2a02:6b8::1')],
    ['2a02:6b8::1/32', address('2a02:6b8::/32')],
    ['::ffff:81.2.69.142', address('81.2.69.142')],
    // Those of documentation, which the demo is written with.
    ['203.0.113.9', address('203.0.113.9')],
    ['2001:db8::1', address('2001:db8::1')],
    ['Evil.Example.', domain('evil.example')],
    ['*.evil.example', domain('evil.example')],
    ['evil[.]example', domain('evil.example')],
    ['evil(.)example', domain('evil.example')],
    ['evil[dot]example', domain('evil.example')],
    ['_dmarc.evil.example', domain('_dmarc.evil.example')],
    ['ÑANDÚ.example', domain('xn--and-6ma2c.example')],
    ['com.pe.evil.example', domain('com.pe.evil.example')],
    ['44D88612FEA8A8F36DE82E1278ABB02F', file('44d88612fea8a8f36de82e1278abb02f')],
    [`${'0a'.repeat(20)}`, file('0a'.repeat(20))],
    [`${'0A'.repeat(32)}`, file('0a'.repeat(32))],
  ])('%s', (written, expected) => {
    expect(readIndicator(written)).toEqual(expected);
  });

  it.each([
    // Of nobody on the internet, so in a list they would be of every machine of the network.
    ['10.0.0.1', 'not-public'],
    ['192.168.1.0/24', 'not-public'],
    ['127.0.0.1', 'not-public'],
    ['0.0.0.0', 'not-public'],
    ['169.254.10.1', 'not-public'],
    ['100.64.0.1', 'not-public'],
    ['224.0.0.1', 'not-public'],
    ['::1', 'not-public'],
    ['fe80::1', 'not-public'],
    ['fd00::/16', 'not-public'],
    ['0.0.0.0/0', 'wide'],
    ['81.0.0.0/7', 'wide'],
    ['::/0', 'wide'],
    ['2a00::/12', 'wide'],
    ['com.pe', 'wide'],
    ['co.uk', 'wide'],
    ['http://evil.example/a.exe', 'url'],
    ['hxxps://evil[.]example', 'url'],
    ['evil.example/a.exe', 'url'],
    ['localhost', 'one-word'],
    ['com', 'one-word'],
    ['.com', 'one-word'],
    ['d41d8cd98f00b204e9800998ecf8427e', 'empty-file'],
    ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'empty-file'],
    ['81.2.69', 'unknown'],
    ['81.2.69.300', 'unknown'],
    ['81.2.69.142/33', 'unknown'],
    ['81.2.69.142/24/8', 'unknown'],
    ['evil..example', 'unknown'],
    ['-evil.example', 'unknown'],
    ['evil example', 'unknown'],
    ['<script>alert(1)</script>', 'url'],
    ["evil.example'--", 'unknown'],
    ['evil.example\u0000', 'unknown'],
    ['', 'unknown'],
    ['a'.repeat(5_000), 'unknown'],
    [`${'a.'.repeat(2_000)}example`, 'unknown'],
  ])('%s cannot be used: %s', (written, problem) => {
    expect(readIndicator(written)).toEqual({ problem });
  });
});

describe('what an event says', () => {
  it('is written as in the lists', () => {
    expect(readDomain('WWW.Evil.Example.')).toBe('www.evil.example');
    expect(readHash('SHA256')).toBeUndefined();
    expect(readHash(' 44D88612FEA8A8F36DE82E1278ABB02F ')).toBe('44d88612fea8a8f36de82e1278abb02f');
  });

  it.each(['81.2.69.142', '81.2.69', 'server', '-', '', 'a b.example', 'ñ', '\ud800.example'])(
    'is not a name: %j',
    (text) => expect(readDomain(text)).toBeUndefined(),
  );
});

it('gives the network of an address', () => {
  expect(firstOf('81.2.69.142', 24)).toBe('81.2.69.0');
  expect(firstOf('81.2.69.142', 25)).toBe('81.2.69.128');
  expect(firstOf('81.2.69.142', 32)).toBe('81.2.69.142');
  expect(firstOf('81.2.69.142', 9)).toBe('81.0.0.0');
  expect(firstOf('2a02:6b8:1234::1', 33)).toBe('2a02:6b8::');
  expect(firstOf('2a02:6b8:9234::1', 33)).toBe('2a02:6b8:8000::');
});
