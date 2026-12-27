/** How each kind of destination gets a message over HTTP (S34), and what its answers mean. */
import { createHmac } from 'node:crypto';
import { webhookBodySchema, type DeliveryErrorCode } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import type { Fetch } from '../../src/connectors/http.js';
import { withoutNames, type Content } from '../../src/notify/content.js';
import { deliver, type Credentials } from '../../src/notify/deliver.js';
import { DeliveryFailure } from '../../src/notify/failure.js';
import { post } from '../../src/notify/http.js';
import { failureFrom } from './failures.js';

const NOW = new Date('2026-12-24T13:40:00.500Z');
const ID = '01930f6e-8a4b-7c2d-9e1f-000000000001';
const reader = {
  language: 'en',
  timeZone: 'UTC',
  dashboardUrl: 'https://ambar.example.org',
} as const;

/** The name of a host is of whoever sends its logs. */
const HOSTILE = '<!channel> *x* [a](https://evil.example) &amp; <b>';
const content: Content = {
  kind: 'alerts',
  total: 2,
  levels: { critical: 2 },
  alerts: [1, 2].map((n) => ({
    id: `01930f6e-8a4b-7c2d-9e1f-00000000000${n}`,
    ruleId: 'r',
    title: 'Reverse shell',
    level: 'critical',
    host: HOSTILE,
    at: '2026-12-24T13:36:52.000Z',
  })),
};

const DESTINATIONS = {
  slack: { kind: 'slack', credentials: { url: 'https://hooks.slack.com/services/T0/B0/secret' } },
  teams: {
    kind: 'teams',
    credentials: { url: 'https://x.environment.api.powerplatform.com/invoke?sig=secret' },
  },
  telegram: {
    kind: 'telegram',
    settings: { chatId: '-100123' },
    credentials: { token: '123456789:AAsecretsecretsecretsecret' },
  },
  webhook: {
    kind: 'webhook',
    credentials: {
      url: 'https://hooks.example.org/ambar?key=secret',
      secret: `whsec_${Buffer.alloc(32, 7).toString('base64')}`,
    },
  },
} as const satisfies Record<string, Credentials>;

interface Sent {
  url: string;
  headers: Record<string, string>;
  body: string;
}

/** Sends a message to a destination that answers `answer`; what it got. */
async function send(
  to: Credentials,
  answer: () => Response | Promise<Response> = () => new Response('ok'),
  message: { content?: Content; short?: boolean } = {},
): Promise<Sent> {
  let sent: Sent | undefined;
  const fetch: Fetch = (url, init) => {
    expect(init).toMatchObject({ method: 'POST', redirect: 'manual' });
    sent = { url, headers: init.headers, body: init.body ?? '' };
    return Promise.resolve(answer());
  };
  await deliver({
    to,
    message: { id: ID, content, createdAt: NOW, short: false, ...message },
    reader,
    now: NOW,
    fetch,
  });
  if (sent === undefined) throw new Error('nothing was sent');
  return sent;
}

describe('Slack', () => {
  it('gets blocks of plain text, with nothing that it would take for its own marks', async () => {
    const { url, headers, body } = await send(DESTINATIONS.slack);
    expect(url).toBe(DESTINATIONS.slack.credentials.url);
    expect(headers['Content-Type']).toBe('application/json; charset=utf-8');
    expect(JSON.parse(body)).toEqual({
      text: '2 new alerts',
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: '2 new alerts', emoji: false } },
        {
          type: 'section',
          text: {
            type: 'plain_text',
            text: [1, 2]
              .map(() => `Critical: Reverse shell (${HOSTILE}), Dec 24, 13:36`)
              .join('\n'),
            emoji: false,
          },
        },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: '<https://ambar.example.org/alerts?status=new|See the alerts>',
          },
        },
      ],
    });
    // The text of the notification does have marks, so there they are written as letters.
    const [first] = content.alerts;
    const one: Content = { ...content, total: 1, alerts: first ? [first] : [] };
    const { body: single } = await send(DESTINATIONS.slack, undefined, { content: one });
    expect(JSON.parse(single)).toMatchObject({
      text: 'Critical alert on &lt;!channel&gt; *x* [a](https://evil.example) &amp;amp; &lt;b&gt;',
    });
  });

  it('gets no more than it takes', async () => {
    const [first] = content.alerts;
    if (first === undefined) throw new Error('no alert');
    const long: Content = {
      ...content,
      total: 10,
      levels: { critical: 10 },
      alerts: Array.from({ length: 10 }, () => ({ ...first, host: 'h'.repeat(700) })),
    };
    const { body } = await send(DESTINATIONS.slack, undefined, { content: long });
    const { blocks } = JSON.parse(body) as { blocks: { text: { text: string } }[] };
    expect(blocks[1]?.text.text).toHaveLength(3000);
    expect(blocks[1]?.text.text.endsWith('…')).toBe(true);
  });

  it('gets whole letters, also where what it takes ends', async () => {
    const [first] = content.alerts;
    if (first === undefined) throw new Error('no alert');
    // A letter that takes two places, such as a drawing. With one letter more before them, the
    // place where the text is cut is the middle of one, in one of the two messages.
    for (const more of ['', '!']) {
      const long: Content = {
        ...content,
        total: 10,
        levels: { critical: 10 },
        alerts: Array.from({ length: 10 }, (_, i) => ({
          ...first,
          title: `Linux Reverse Shell Indicator${i === 0 ? more : ''}`,
          host: '🏰'.repeat(127),
        })),
      };
      for (const to of [DESTINATIONS.slack, DESTINATIONS.telegram]) {
        const { body } = await send(to, undefined, { content: long });
        // Half a letter is written as an escape that no text has; some services refuse it.
        expect(body).not.toMatch(/\\ud[89ab][0-9a-f]{2}/i);
      }
      const { body } = await send(DESTINATIONS.slack, undefined, { content: long });
      const { blocks } = JSON.parse(body) as { blocks: { text: { text: string } }[] };
      expect(blocks[1]?.text.text.length).toBeGreaterThanOrEqual(2999);
      expect(blocks[1]?.text.text.endsWith('…')).toBe(true);
    }
  });
});

describe('Teams', () => {
  it('gets a card whose text has no marks of format', async () => {
    const { url, body } = await send(DESTINATIONS.teams, () => new Response(null, { status: 202 }));
    expect(url).toBe(DESTINATIONS.teams.credentials.url);
    const { type, attachments } = JSON.parse(body) as {
      type: string;
      attachments: { contentType: string; content: { type: string; body: object[] } }[];
    };
    expect([type, attachments.length]).toEqual(['message', 1]);
    expect(attachments[0]?.contentType).toBe('application/vnd.microsoft.card.adaptive');
    expect(attachments[0]?.content).toMatchObject({
      type: 'AdaptiveCard',
      actions: [
        {
          type: 'Action.OpenUrl',
          title: 'See the alerts',
          url: 'https://ambar.example.org/alerts?status=new',
        },
      ],
    });
    // A `TextBlock` reads Markdown; a `RichTextBlock` does not.
    const blocks = attachments[0]?.content.body ?? [];
    expect(blocks).toHaveLength(3);
    for (const block of blocks) expect(block).toMatchObject({ type: 'RichTextBlock' });
    expect(JSON.stringify(blocks)).toContain(JSON.stringify(HOSTILE).slice(1, -1));
  });
});

describe('Telegram', () => {
  it('gets text without a way to read it and without a preview of any link', async () => {
    const { url, body } = await send(DESTINATIONS.telegram);
    expect(url).toBe(
      'https://api.telegram.org/bot123456789:AAsecretsecretsecretsecret/sendMessage',
    );
    const line = `Critical: Reverse shell (${HOSTILE}), Dec 24, 13:36`;
    expect(JSON.parse(body)).toEqual({
      chat_id: '-100123',
      text: `2 new alerts\n\n${line}\n${line}\n\nSee the alerts: https://ambar.example.org/alerts?status=new`,
      entities: expect.any(Array) as unknown[],
      link_preview_options: { is_disabled: true },
    });
  });

  /** What Telegram is told to take as it is, and to make no link nor mention of. */
  const code = async (more: { host?: string | null; title?: string }, times = 1) => {
    const [first] = content.alerts;
    if (first === undefined) throw new Error('no alert');
    const alerts = Array.from({ length: times }, () => ({ ...first, ...more }));
    const said: Content = { ...content, total: times, levels: { critical: times }, alerts };
    const { body } = await send(DESTINATIONS.telegram, undefined, { content: said });
    const { text, entities } = JSON.parse(body) as {
      text: string;
      entities: { type: string; offset: number; length: number }[];
    };
    for (const { type, offset, length } of entities) {
      expect(type).toBe('code');
      expect(length).toBeGreaterThan(0);
      expect(offset + length).toBeLessThanOrEqual(text.length);
    }
    return { text, names: entities.map((e) => text.slice(e.offset, e.offset + e.length)) };
  };

  it('is told that the names are names, so that it makes no link nor mention of them', async () => {
    const host = '@support 🏰 login.evil.example';
    expect(await code({ host })).toMatchObject({ names: [host, 'Reverse shell'] });
    // Those that a rule is named after are written by others too.
    const title = 'Connection to login.evil.example';
    expect((await code({ host: null, title })).names).toEqual([title]);
    // A name cannot end its own marks, and one that nobody sees is none.
    const { text, names } = await code({ host: 'a\ue001evil.example\ue000b' });
    expect(names[0]).toBe('a evil.example b');
    expect(text).not.toMatch(/[\ue000\ue001]/);
    expect((await code({ host: '\u200b\ue000' })).names).toEqual(['Reverse shell']);
  });

  it('is told so of what is left of them when the text is cut', async () => {
    const { text, names } = await code({ host: 'h'.repeat(700) }, 10);
    expect(text).toHaveLength(4096);
    expect(names.at(-1)).toMatch(/^h+…$/);
  });

  it.each<[number, object | string, DeliveryErrorCode, number | undefined]>([
    [400, { ok: false, description: 'Bad Request: chat not found' }, 'gone', undefined],
    [400, { ok: false, description: 'Bad Request: message is too long' }, 'refused', undefined],
    [401, { ok: false, description: 'Unauthorized' }, 'not_allowed', undefined],
    [403, { ok: false, description: 'Forbidden: bot was blocked' }, 'not_allowed', undefined],
    [404, { ok: false, description: 'Not Found' }, 'not_allowed', undefined],
    [429, { ok: false, parameters: { retry_after: 35 } }, 'busy', 35_000],
    [502, '<html>Bad gateway</html>', 'failing', undefined],
  ])('says with %i and %o that it is %s', async (status, answer, code, retryAfterMs) => {
    const text = typeof answer === 'string' ? answer : JSON.stringify(answer);
    const failure = await failureFrom(
      send(DESTINATIONS.telegram, () => new Response(text, { status })),
    );
    expect(failure).toMatchObject({ code, status, retryAfterMs });
  });
});

describe('a webhook', () => {
  it('gets the facts, signed as the Standard Webhooks specification says', async () => {
    const { url, headers, body } = await send(DESTINATIONS.webhook);
    expect(url).toBe(DESTINATIONS.webhook.credentials.url);
    const read = webhookBodySchema.parse(JSON.parse(body));
    expect(read).toMatchObject({
      type: 'alerts.new',
      timestamp: NOW.toISOString(),
      data: {
        total: 2,
        levels: { critical: 2 },
        dashboardUrl: 'https://ambar.example.org',
        alerts: [{ title: 'Reverse shell', host: HOSTILE }, {}],
      },
    });
    // As its own documentation tells whoever receives it to check it.
    const id = headers['webhook-id'];
    const seconds = headers['webhook-timestamp'];
    expect([id, seconds]).toEqual([`msg_${ID}`, '1798119600']);
    const key = Buffer.alloc(32, 7);
    const expected = createHmac('sha256', key).update(`${id}.${seconds}.${body}`).digest('base64');
    expect(headers['webhook-signature']).toBe(`v1,${expected}`);
  });

  it('gets the facts without a name when it refused them as they were', async () => {
    const { body } = await send(DESTINATIONS.webhook, undefined, { short: true });
    const [first, second] = content.alerts.map(({ id, ruleId, level, at }) => {
      return { id, ruleId, level, at };
    });
    // It is the same message, so whoever reads it has the same type and the same numbers.
    expect(webhookBodySchema.parse(JSON.parse(body))).toEqual({
      type: 'alerts.new',
      timestamp: NOW.toISOString(),
      data: {
        total: 2,
        levels: { critical: 2 },
        alerts: [first, second],
        namesLeftOut: true,
        dashboardUrl: 'https://ambar.example.org',
      },
    });
    const { body: slack } = await send(DESTINATIONS.slack, undefined, { short: true });
    expect(JSON.parse(slack)).toMatchObject({ text: 'There is something new in Ámbar' });
    expect(slack).not.toContain('evil');
  });

  it('has no word of others in what is said without names, whatever the message is about', () => {
    const others = 'written-by-others';
    const at = NOW.toISOString();
    const numbers = { total: 1, levels: {}, unseen: 1, openCases: 1, casesWithoutOwner: 1 };
    const all: Content[] = [
      {
        kind: 'alerts',
        total: 1,
        levels: {},
        alerts: [{ id: ID, ruleId: ID, title: others, level: 'low', host: others, at }],
      },
      {
        kind: 'cases',
        total: 1,
        changes: [
          {
            id: ID,
            number: 7,
            title: others,
            what: 'closed',
            by: others,
            to: others,
            resolution: 'benign',
            action: others,
          },
        ],
      },
      {
        kind: 'summary',
        from: at,
        to: at,
        ...numbers,
        silentHosts: 1,
        hosts: [{ name: others, points: 80 }],
      },
    ];
    for (const one of all) {
      expect(JSON.stringify(one)).toContain(others);
      expect(JSON.stringify(withoutNames(one))).not.toContain(others);
      expect(withoutNames(one)).toMatchObject({ kind: one.kind, total: 1 });
    }
  });
});

describe('what an answer means', () => {
  it.each<[number, DeliveryErrorCode]>([
    [302, 'refused'],
    [400, 'refused'],
    [401, 'not_allowed'],
    [403, 'not_allowed'],
    [404, 'gone'],
    [410, 'gone'],
    [408, 'busy'],
    [429, 'busy'],
    [500, 'failing'],
    [503, 'failing'],
  ])('is by its status: %i is %s', async (status, code) => {
    const headers = { 'Retry-After': '90', Location: 'https://evil.example/' };
    const failure = await failureFrom(
      send(DESTINATIONS.slack, () => new Response('no', { status, headers })),
    );
    expect(failure).toMatchObject({ code, status, retryAfterMs: 90_000 });
  });

  it.each<[string, DeliveryErrorCode]>([
    ['ENOTFOUND', 'unreachable'],
    ['ECONNREFUSED', 'unreachable'],
    ['UND_ERR_CONNECT_TIMEOUT', 'unreachable'],
    ['CERT_HAS_EXPIRED', 'certificate'],
    ['DEPTH_ZERO_SELF_SIGNED_CERT', 'certificate'],
    ['ERR_TLS_CERT_ALTNAME_INVALID', 'certificate'],
    ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'certificate'],
  ])('is of the connection when there is none: %s is %s', async (cause, code) => {
    const failure = await failureFrom(
      send(DESTINATIONS.webhook, () => {
        const secret = DESTINATIONS.webhook.credentials.url;
        throw new TypeError(`fetch failed ${secret}`, { cause: { code: cause } });
      }),
    );
    expect(failure).toMatchObject({ code, status: null });
    // Nothing of the address goes on in the error, nor in its cause.
    expect(failure.message).not.toContain('secret');
    expect(failure.cause).toBeUndefined();
  });

  it.each(Object.entries(DESTINATIONS))(
    'of %s is a yes from its status on, whatever comes after it and however long that takes',
    async (_kind, to) => {
      let left = false;
      const endless = new ReadableStream<Uint8Array>({
        start: (controller) => controller.enqueue(new Uint8Array(2).fill(97)),
        cancel() {
          left = true;
        },
      });
      const sending = send(to, () => new Response(endless, { status: 200 }));
      const late = new Promise<'waiting'>((resolve) => setTimeout(resolve, 2_000, 'waiting'));
      // The other side did what it was told: nobody waits for it to end what it writes.
      expect(await Promise.race([sending.then(() => 'sent' as const), late])).toBe('sent');
      expect(left).toBe(true);
    },
  );

  it('is read when it is a yes too, by who asks what was answered', async () => {
    // Not a message: whoever asks a question with `post` gets what a yes says.
    const answer = await post({
      fetch: () => Promise.resolve(new Response('{"said":"this"}', { status: 200 })),
      url: 'https://api.example.org/ask',
      body: '{}',
      now: NOW,
    });
    expect(answer).toMatchObject({ ok: true, status: 200, text: '{"said":"this"}' });
  });

  it('is not read past its first letters', async () => {
    let given = 0;
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        given += 1;
        controller.enqueue(new Uint8Array(1024).fill(97));
      },
    });
    const failure = await failureFrom(
      send(DESTINATIONS.slack, () => new Response(endless, { status: 500 })),
    );
    expect(failure).toBeInstanceOf(DeliveryFailure);
    expect(given).toBeLessThan(10);
  });
});
