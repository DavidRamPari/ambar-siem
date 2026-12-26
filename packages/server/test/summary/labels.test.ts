/** Names that do not leave the server (S37): a label in their place, and the names back after. */
import { describe, expect, it } from 'vitest';
import { createLabels } from '../../src/summary/labels.js';

describe('labels', () => {
  it('gives each name one, the same each time and whatever its capitals', () => {
    const labels = createLabels();
    expect(labels.of('HOST', 'web-01')).toBe('HOST-1');
    expect(labels.of('HOST', 'db-01')).toBe('HOST-2');
    expect(labels.of('HOST', 'WEB-01')).toBe('HOST-1');
    expect(labels.of('USER', 'web-01')).toBe('USER-1');
    expect(labels.count()).toBe(3);
  });

  it('hides every name in what somebody wrote, the longest first', () => {
    const labels = createLabels();
    labels.know('HOST', 'web-01');
    labels.know('HOST', 'web-01.corp.example.com');
    labels.know('USER', 'maria');
    labels.know('IP', '203.0.113.7');
    labels.know('USER', 'jose');
    expect(
      labels.hide('MARIA entered web-01.corp.example.com from 203.0.113.7, and then Web-01.'),
    ).toBe('USER-1 entered HOST-1 from IP-1, and then HOST-2.');
    // Of jose nobody spoke.
    expect(labels.count()).toBe(4);
    expect(labels.show('HOST-2 and HOST-1')).toBe('web-01 and web-01.corp.example.com');
  });

  it('counts how much of what somebody wrote is a label', () => {
    const labels = createLabels();
    // What whoever tries passwords tries is a name of the case, and also a word.
    for (const name of ['mail', 'backup', 'user']) labels.know('USER', name);
    labels.of('HOST', 'web-01');
    expect(labels.inWritten()).toEqual({ words: 0, labels: 0 });
    expect(labels.hide('The mail server was patched. No  user data was touched')).toBe(
      'The USER-1 server was patched. No USER-2 data was touched',
    );
    expect(labels.inWritten()).toEqual({ words: 10, labels: 2 });
    labels.hide('Nothing on web-01');
    labels.hide('');
    expect(labels.inWritten()).toEqual({ words: 13, labels: 3 });
  });

  it('gives one label to a name that is of a host and of a user', () => {
    const labels = createLabels();
    labels.know('HOST', 'backup');
    labels.know('USER', 'backup');
    expect(labels.hide('backup, and Backup')).toBe('HOST-1, and HOST-1');
  });

  it('leaves what says of nobody who they are', () => {
    const labels = createLabels();
    for (const name of ['-', 'a', '', '.', '...']) labels.know('USER', name);
    labels.know('IP', '::1');
    expect(labels.hide('a well-known one - from ::1...')).toBe('a well-known one - from IP-1...');
  });

  it('takes the domain that goes with a name too', () => {
    const labels = createLabels();
    labels.of('HOST', 'web-01');
    labels.of('USER', 'maria');
    expect(labels.hide('web-01.acme.pe, ACME\\maria and maria@acme.pe.')).toBe(
      'HOST-1, USER-1 and USER-2.',
    );
    expect(labels.hide('It was web-01. Then it stopped')).toBe('It was HOST-1. Then it stopped');
  });

  it('leaves a longer word that has a name inside', () => {
    const labels = createLabels();
    labels.of('HOST', 'web');
    labels.of('USER', 'ana');
    expect(labels.hide('the website of Anabel, a banana and web')).toBe(
      'the website of Anabel, a banana and HOST-1',
    );
  });

  it('hides addresses that no alert names, of the network and of mail', () => {
    const labels = createLabels();
    expect(labels.hide('He writes from juan@acme.pe (10.1.2.3, fe80::1), at 10:30.')).toBe(
      'He writes from USER-1 (IP-1, IP-2), at 10:30.',
    );
  });

  it('hides an address that no alert names however it is written', () => {
    const labels = createLabels();
    expect(
      labels.hide(
        'It got http://198.51.100.7:8080/a.sh from `10.20.30.40:5432`, all of 10.20.0.0/16, ' +
          '[2001:db8::1]:443 and fe80::2: then 203.0.113.9-203.0.113.20.',
      ),
    ).toBe(
      'It got http://IP-1:8080/a.sh from `IP-2:5432`, all of IP-3/16, ' +
        '[IP-4]:443 and IP-5: then IP-6-IP-7.',
    );
  });

  it('takes no number for an address', () => {
    const labels = createLabels();
    const text =
      'The disk was 99.5 full after 1.5 hours; nginx 1.24.0, at 10.30, for 1,250.75. ' +
      'Part 1.2.3.4.5, at 10:30:15, from 00:1a:2b:3c:4d:5e.';
    expect(labels.hide(text)).toBe(text);
    expect(labels.count()).toBe(0);
  });

  it('hides a name that is known with its domain where it is written without it', () => {
    const labels = createLabels();
    labels.know('HOST', 'web-01.corp.example.com');
    labels.know('USER', 'CORP\\maria');
    labels.know('USER', 'jose@corp.example.com');
    expect(labels.hide('Maria and jose entered WEB-01, and then web-01.corp.example.com.')).toBe(
      'USER-1 and USER-2 entered HOST-1, and then HOST-1.',
    );
    expect(labels.hide('It was ACME\\jose.')).toBe('It was USER-2.');
    // The name that comes back is the whole one.
    expect(labels.show('HOST-1, USER-1, USER-2')).toBe(
      'web-01.corp.example.com, CORP\\maria, jose@corp.example.com',
    );
  });

  it('takes a name that is known as it is before the short one of another', () => {
    const labels = createLabels();
    labels.know('HOST', 'db.corp.example.com');
    labels.know('HOST', 'db');
    expect(labels.of('HOST', 'db')).toBe('HOST-1');
    expect(labels.hide('db and db.corp.example.com')).toBe('HOST-1 and HOST-2');
  });

  it('makes no short name of an address, of a number or of a mail that somebody wrote', () => {
    const labels = createLabels();
    labels.know('HOST', '10.0.0.5');
    labels.know('HOST', '10.example.com');
    expect(
      labels.hide('In 10 minutes root@10.9.8.7 found the root of it, and info@acme.pe has info'),
    ).toBe('In 10 minutes USER-1 found the root of it, and USER-2 has info');
  });

  it('reads no pattern in a name', () => {
    const labels = createLabels();
    labels.know('USER', 'x.*y');
    labels.know('USER', '$&1(a');
    expect(labels.hide('a x.*y b $&1(a c xaay')).toBe('a USER-1 b USER-2 c xaay');
    expect(labels.show('USER-1 and USER-2')).toBe('x.*y and $&1(a');
  });

  it('puts the names back however the AI wrote the labels, and leaves those that are not', () => {
    const labels = createLabels();
    labels.of('HOST', 'web-01');
    labels.of('PERSON', 'Ana');
    expect(labels.show('Person-1 looked at host\u20111, and at HOST-12 and HOST-2.')).toBe(
      'Ana looked at web-01, and at HOST-12 and HOST-2.',
    );
  });

  it('goes through a text once, however many names there are', () => {
    const labels = createLabels();
    for (let i = 0; i < 50_000; i += 1) labels.know('USER', `user${i}`);
    // Made to be slow: of every length, and all of them begin as a word that is everywhere.
    for (let i = 4; i < 500; i += 1) labels.know('USER', 'the'.padEnd(i, 'x'));
    const text = `${'aaaa@'.repeat(400)} ${'the user49999 '.repeat(140)}`;
    for (let i = 0; i < 60; i += 1) expect(labels.hide(text)).not.toContain('user49999');
  });
});
