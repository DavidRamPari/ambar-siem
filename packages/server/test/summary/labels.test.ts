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
    labels.of('HOST', 'web-01');
    labels.of('HOST', 'web-01.corp.example.com');
    labels.of('USER', 'maria');
    labels.of('IP', '203.0.113.7');
    expect(
      labels.hide('MARIA entered web-01.corp.example.com from 203.0.113.7, and then Web-01.'),
    ).toBe('USER-1 entered HOST-2 from IP-1, and then HOST-1.');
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

  it('reads no pattern in a name', () => {
    const labels = createLabels();
    labels.of('USER', '.*');
    labels.of('USER', '$&(');
    expect(labels.hide('a .* b $&( c')).toBe('a USER-1 b USER-2 c');
    expect(labels.show('USER-1 and USER-2')).toBe('.* and $&(');
  });

  it('puts the names back however the AI wrote the labels, and leaves those that are not', () => {
    const labels = createLabels();
    labels.of('HOST', 'web-01');
    labels.of('PERSON', 'Ana');
    expect(labels.show('Person-1 looked at host\u20111, and at HOST-12 and HOST-2.')).toBe(
      'Ana looked at web-01, and at HOST-12 and HOST-2.',
    );
  });

  it('stays quick with a long text and many names', () => {
    const labels = createLabels();
    for (let i = 0; i < 300; i += 1) labels.of('HOST', `host-${i}`);
    const text = 'aaaa@'.repeat(800) + ' host-299 '.repeat(200);
    const hidden = labels.hide(text);
    expect(hidden).toContain('HOST-300');
    expect(hidden).not.toContain('host-299');
  });
});
