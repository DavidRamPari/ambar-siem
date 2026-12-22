/**
 * The search language (S20): what each way of writing means, what logs are full of and
 * must not be mistaken for a field, where a mistake is pointed at, and that no text makes
 * the parser fail in another way or take long.
 */
import { describe, expect, it } from 'vitest';
import {
  editSearch,
  MAX_SEARCH_LENGTH,
  MAX_SEARCH_TERMS,
  parseSearch,
  SEARCH_ERRORS,
  searchMarks,
  searchTerm,
  type FieldTest,
  type Pattern,
  type Search,
} from '../src/index.js';

function parsed(text: string): Search {
  const result = parseSearch(text);
  if (!result.ok) throw new Error(`${text}: ${result.error.code} at ${result.error.position}`);
  return result.search;
}

const many = { any: 'many' } as const;
const one = { any: 'one' } as const;
const text = (...pattern: Pattern): Search => ({ kind: 'text', pattern });
const field = (name: string, test: FieldTest): Search => ({ kind: 'field', field: name, test });
const like = (name: string, ...pattern: Pattern): Search => field(name, { kind: 'like', pattern });
const and = (...parts: Search[]): Search => ({ kind: 'and', parts });
const or = (...parts: Search[]): Search => ({ kind: 'or', parts });
const not = (part: Search): Search => ({ kind: 'not', part });

describe('text', () => {
  it('is one word, several that must all be there, or a phrase in quotes', () => {
    expect(parsed('sekurlsa')).toEqual(text('sekurlsa'));
    expect(parsed('  failed   password ')).toEqual(and(text('failed'), text('password')));
    expect(parsed('"failed password"')).toEqual(text('failed password'));
    expect(parsed('"say ""hi"" now"')).toEqual(text('say "hi" now'));
  });

  it('takes wildcards out of quotes, and quotes make them plain text', () => {
    expect(parsed('*katz')).toEqual(text(many, 'katz'));
    expect(parsed('mimi**k?tz')).toEqual(text('mimi', many, 'k', one, 'tz'));
    expect(parsed('"what?*"')).toEqual(text('what?*'));
    expect(parsed('*"-enc JAB"*')).toEqual(text(many, '-enc JAB', many));
  });

  it('means everything when nothing is asked', () => {
    for (const nothing of ['', '   ', '*', '**', '?*']) {
      expect(parsed(nothing), nothing).toEqual({ kind: 'everything' });
    }
  });

  it('is what logs are full of, without quotes', () => {
    for (const raw of [
      'http://203.0.113.9/x.sh',
      'ldap://203.0.113.9:1389/a',
      String.raw`C:\Windows\System32\cmd.exe`,
      'D:/tools',
      '10:22:33',
      '2001:db8::1',
      'fe80::1/64',
      '00:1a:2b:3c:4d:5e',
      'ab:cd:ef:01:23:45',
      'pam_unix(sshd:auth)',
      'sshd[812]:',
      '<script>alert(1)</script>',
      '../../etc/passwd',
      '-enc',
      '--help',
      "'",
      '1=1--',
      'user=root',
      'a>b',
      '&&',
      '||',
      '{"a":1}'.replaceAll('"', ''),
    ]) {
      expect(parsed(raw), raw).toEqual(text(raw));
    }
  });
});

describe('fields', () => {
  it('have a value, with or without wildcards and quotes', () => {
    expect(parsed('user:root')).toEqual(like('user', 'root'));
    expect(parsed('host:web-*')).toEqual(like('host', 'web-', many));
    expect(parsed('user:"Ana María"')).toEqual(like('user', 'Ana María'));
    expect(parsed('user:""')).toEqual(like('user'));
    expect(parsed('cs-user-agent:*sqlmap*')).toEqual(like('cs-user-agent', many, 'sqlmap', many));
    expect(parsed('"Client App":Browser')).toEqual(like('Client App', 'Browser'));
    expect(parsed(String.raw`Image:*\cmd.exe`)).toEqual(like('Image', many, String.raw`\cmd.exe`));
    expect(parsed(String.raw`TargetObject:\REGISTRY\MACHINE\*`)).toEqual(
      like('TargetObject', String.raw`\REGISTRY\MACHINE` + '\\', many),
    );
    expect(parsed('cs-uri-query:<script>*')).toEqual(like('cs-uri-query', '<script>', many));
    expect(parsed('CommandLine:*"-enc JAB"*')).toEqual(like('CommandLine', many, '-enc JAB', many));
    expect(parsed('url.path:/a(1).php')).toEqual(like('url.path', '/a(1).php'));
    expect(parsed('Hashes:MD5=0a')).toEqual(like('Hashes', 'MD5=0a'));
  });

  it('are there or not', () => {
    expect(parsed('user:*')).toEqual(field('user', { kind: 'present' }));
    expect(parsed('not user:*')).toEqual(not(field('user', { kind: 'present' })));
    expect(parsed('user:"*"')).toEqual(like('user', '*'));
  });

  it('are compared with a number, however it is spaced', () => {
    const atLeast500 = field('sc-status', { kind: 'compare', op: '>=', number: 500 });
    for (const way of ['sc-status>=500', 'sc-status >= 500', 'sc-status>= 500']) {
      expect(parsed(way), way).toEqual(atLeast500);
    }
    expect(parsed('sc-status:>=500')).toEqual(atLeast500);
    expect(parsed('port<1024 port>-1.5')).toEqual(
      and(
        field('port', { kind: 'compare', op: '<', number: 1024 }),
        field('port', { kind: 'compare', op: '>', number: -1.5 }),
      ),
    );
    // Without a number after it, it is text.
    expect(parsed('port>x')).toEqual(text('port>x'));
    expect(parsed('port:>x')).toEqual(like('port', '>x'));
    expect(parsed('sc-bytes>5x')).toEqual(text('sc-bytes>5x'));
  });

  it('take an address or a network, and in quotes the text of one', () => {
    const network = (address: string, bits: number) =>
      field('ip', { kind: 'network', address, bits });
    expect(parsed('ip:10.20.0.0/16')).toEqual(network('10.20.0.0', 16));
    expect(parsed('ip:10.20.0.5')).toEqual(network('10.20.0.5', 32));
    expect(parsed('ip:2001:db8::/32')).toEqual(network('2001:db8::', 32));
    expect(parsed('ip:fe80::1')).toEqual(network('fe80::1', 128));
    expect(parsed('ip:"10.20.0.5"')).toEqual(like('ip', '10.20.0.5'));
    expect(parsed('ip:10.20.*')).toEqual(like('ip', '10.20.', many));
    expect(parsed('ip:10.20.0.0/33')).toEqual(like('ip', '10.20.0.0/33'));
    expect(parsed('ip:10.20.0')).toEqual(like('ip', '10.20.0'));
  });

  it('take a list, and what is said inside is about the field', () => {
    expect(parsed('user:(root or admin)')).toEqual(or(like('user', 'root'), like('user', 'admin')));
    expect(parsed('user:(* and not (root or "a b"))')).toEqual(
      and(field('user', { kind: 'present' }), not(or(like('user', 'root'), like('user', 'a b')))),
    );
    expect(parsed('port:(>1024 and <2000)')).toEqual(
      and(
        field('port', { kind: 'compare', op: '>', number: 1024 }),
        field('port', { kind: 'compare', op: '<', number: 2000 }),
      ),
    );
    expect(parsed('ip:(10.0.0.0/8 or ::1)')).toEqual(
      or(
        field('ip', { kind: 'network', address: '10.0.0.0', bits: 8 }),
        field('ip', { kind: 'network', address: '::1', bits: 128 }),
      ),
    );
  });
});

describe('and, or, not', () => {
  it('bind as they are read: not, then and, then or', () => {
    const [a, b, c] = [text('a'), text('b'), text('c')];
    expect(parsed('a or b c')).toEqual(or(a, and(b, c)));
    expect(parsed('a and b or c')).toEqual(or(and(a, b), c));
    expect(parsed('not a b')).toEqual(and(not(a), b));
    expect(parsed('not (a b)')).toEqual(not(and(a, b)));
    expect(parsed('not not a')).toEqual(not(not(a)));
    expect(parsed('(a or b)c')).toEqual(and(or(a, b), c));
    expect(parsed('((a))')).toEqual(a);
    expect(parsed('a AND b Or NOT c')).toEqual(or(and(a, b), not(c)));
    expect(parsed('a or(b)')).toEqual(or(a, b));
  });

  it('are words inside quotes or within a longer one', () => {
    expect(parsed('"or"')).toEqual(text('or'));
    expect(parsed('android nota order')).toEqual(and(text('android'), text('nota'), text('order')));
    expect(parsed('or:x')).toEqual(like('or', 'x'));
  });
});

describe('a mistake', () => {
  it.each([
    ['"abc', 'unclosed_quote', 0],
    ['user:"abc def', 'unclosed_quote', 5],
    ['a (b or c', 'unclosed_parenthesis', 2],
    ['user:(root', 'unclosed_parenthesis', 5],
    ['a)', 'unexpected_parenthesis', 1],
    ['(a))', 'unexpected_parenthesis', 3],
    ['()', 'missing_term', 1],
    ['a or', 'missing_term', 4],
    ['or a', 'missing_term', 0],
    ['a and or b', 'missing_term', 6],
    ['not', 'missing_term', 3],
    ['""', 'missing_term', 0],
    ['user:', 'missing_value', 4],
    ['user: root', 'missing_value', 4],
    ['(user:)', 'missing_value', 5],
    ['user:(root admin)', 'missing_operator', 11],
    ['a \u0000', 'bad_character', 2],
    ['\u{1F600} \ud800x', 'bad_character', 3],
    ['"\udc00"', 'bad_character', 1],
    ['x'.repeat(MAX_SEARCH_LENGTH + 1), 'too_long', MAX_SEARCH_LENGTH],
    ['a '.repeat(MAX_SEARCH_TERMS + 1), 'too_complex', MAX_SEARCH_TERMS * 2],
    ['('.repeat(40), 'too_complex', 32],
    ['not '.repeat(40), 'too_complex', 128],
  ])('%s: %s at %i', (wrong, code, position) => {
    expect(parseSearch(wrong)).toEqual({ ok: false, error: { code, position } });
  });
});

describe('any text at all', () => {
  /** Numbers that repeat: a failure can be looked at again. */
  function random(seed: number): () => number {
    let state = seed;
    return () => {
      state = (state * 1103515245 + 12345) % 2147483648;
      return state / 2147483648;
    };
  }

  it('is a search or a mistake with its place, and nothing else', () => {
    const next = random(7);
    const pieces = [
      ' ',
      ' ',
      '(',
      ')',
      '"',
      '""',
      ':',
      '*',
      '?',
      '>',
      '<',
      '=',
      '/',
      '\\',
      '-',
      '.',
      'and',
      'or',
      'not',
      'user',
      'ip:',
      'a',
      '1',
      '10.0.0.1',
      '/8',
      '::',
      'ñ',
      '\u{1F600}',
      '\ud800',
      '\n',
      '\u0000',
    ];
    let good = 0;
    for (let i = 0; i < 50_000; i += 1) {
      const length = Math.floor(next() * 14);
      const wrote = Array.from({ length }, () => pieces[Math.floor(next() * pieces.length)]).join(
        '',
      );
      const result = parseSearch(wrote);
      if (result.ok) {
        good += 1;
      } else {
        expect(SEARCH_ERRORS[result.error.code], wrote).toBeDefined();
        expect(result.error.position, wrote).toBeGreaterThanOrEqual(0);
        expect(result.error.position, wrote).toBeLessThanOrEqual(wrote.length);
      }
    }
    expect(good).toBeGreaterThan(5000);
  });

  it('takes no time, however it is made', () => {
    const start = performance.now();
    for (const piece of ['(', '"', '""', 'a:', ':', '1:', '*', '>', 'not ', 'a>', ' ', '((a) ']) {
      parseSearch(piece.repeat(MAX_SEARCH_LENGTH).slice(0, MAX_SEARCH_LENGTH));
    }
    expect(performance.now() - start).toBeLessThan(500);
  });
});

describe('searchTerm', () => {
  it('writes a field and a value that are read back as they are', () => {
    const values = [
      'root',
      'ANDES\\ana',
      'Ana María',
      'say "hi"',
      '*',
      'what?',
      '',
      'or',
      '10.0.0.1',
      '10.0.0.0/8',
      '>=5',
      '(x)',
      'C:\\Program Files\\a b.exe',
      '/index.php?id=1 or 1=1',
      'a\nb',
      '-1',
    ];
    for (const value of values) {
      const search = parsed(searchTerm('user', value));
      if (value === '10.0.0.1') {
        expect(search).toEqual(field('user', { kind: 'network', address: value, bits: 32 }));
      } else {
        // A network too: the event says those characters, not an address of it.
        expect(search, value).toEqual(value === '' ? like('user') : like('user', value));
      }
    }
    expect(parsed(searchTerm('Client App', 'x'))).toEqual(like('Client App', 'x'));
    expect(parsed(searchTerm('sc-status', 404))).toEqual(like('sc-status', '404'));
  });
});

describe('searchMarks', () => {
  const marked = (text: string) =>
    searchMarks(text).map(({ kind, start, end }) => `${kind} ${text.slice(start, end)}`);

  it('finds the fields and the operators, and nothing in what is only text', () => {
    expect(marked('user:(root OR admin) and not "Client App":x* sc-status >= 500')).toEqual([
      'field user',
      'operator OR',
      'operator and',
      'operator not',
      'field "Client App"',
      'field sc-status',
    ]);
    expect(marked('http://a.b/c 10:22:33 "x or user:y" android C:\\temp')).toEqual([]);
  });

  it('keeps what comes before a mistake, so the text keeps its colours while it is typed', () => {
    expect(marked('host:web-01 or (user:root and "no end')).toEqual([
      'field host',
      'operator or',
      'field user',
      'operator and',
    ]);
    expect(marked(`user:root ${'a'.repeat(MAX_SEARCH_LENGTH)}`)).toEqual([]);
  });
});

describe('editSearch', () => {
  const toggle = (text: string, name: string, value: string, use: 'kept' | 'left_out') =>
    editSearch(text).toggle(name, value, use);

  it('adds a value after what is there, as it was written', () => {
    expect(toggle('', 'user', 'root', 'kept')).toBe('user:root');
    expect(toggle(' failed  AND ssh ', 'user', 'Ana María', 'left_out')).toBe(
      'failed  AND ssh not user:"Ana María"',
    );
    // The new part is about everything an `or` finds, not about its last value.
    expect(toggle('failed or refused', 'host', 'db-01', 'kept')).toBe(
      '(failed or refused) host:db-01',
    );
    expect(toggle('user:(a or b)', 'host', 'db-01', 'kept')).toBe('user:(a or b) host:db-01');
  });

  it('takes away or turns around a value that the search already uses', () => {
    const text = 'failed and not user:root and (host:a or host:b) ip:10.0.0.1';
    const editor = editSearch(text);
    expect(editor.useOf('user', 'ROOT')).toBe('left_out');
    expect(editor.useOf('ip', '10.0.0.1')).toBe('kept');
    // One of the values of an `or` is neither asked for nor left out.
    expect(editor.useOf('host', 'a')).toBeUndefined();
    expect(editor.toggle('user', 'root', 'left_out')).toBe('failed (host:a or host:b) ip:10.0.0.1');
    expect(editor.toggle('user', 'root', 'kept')).toBe(
      'failed (host:a or host:b) ip:10.0.0.1 user:root',
    );
    expect(editSearch('user:root').toggle('user', 'root', 'kept')).toBe('');
    expect(editSearch('not (user:root)').useOf('user', 'root')).toBe('left_out');
  });

  it('counts a text with a mistake as no search', () => {
    expect(editSearch('a or (b').useOf('user', 'root')).toBeUndefined();
    expect(toggle('a or (b', 'user', 'root', 'kept')).toBe('user:root');
  });

  it('gives a text that says what was asked, whatever the value', () => {
    for (const value of ['a "b" c', '*', 'or', '', 'x)', '10.0.0.0/8', 'C:\\a b', 'ñ\n', '-']) {
      for (const text of ['', 'x or y', 'not z', 'a:(b or c) "d e"']) {
        for (const use of ['kept', 'left_out'] as const) {
          const added = toggle(text, 'the field', value, use);
          expect(editSearch(added).useOf('the field', value), added).toBe(use);
          const before = text === 'x or y' ? '(x or y)' : text;
          expect(toggle(added, 'the field', value, use)).toBe(before);
        }
      }
    }
  });
});
