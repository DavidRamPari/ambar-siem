/** What a destination of notifications can be (S34). */
import { describe, expect, it } from 'vitest';
import {
  destinationCreateBodySchema,
  destinationRulesSchema,
  destinationUpdateBodySchema,
  emailSettingsSchema,
  teamsCredentialsSchema,
  telegramCredentialsSchema,
  telegramSettingsSchema,
  webhookAddressSchema,
} from '../src/index.js';

const rules = {
  level: 'high',
  hours: { days: [5, 1, 1, 3], from: '09:00', to: '18:00', outside: 'critical' },
  cases: true,
  summaryAt: '08:00',
  summaryOf: 'day',
  timeZone: 'America/Lima',
};

describe('what a destination is told', () => {
  it('has a level, hours, cases and a summary', () => {
    expect(destinationRulesSchema.parse(rules)).toEqual({
      ...rules,
      hours: { ...rules.hours, days: [1, 3, 5] },
    });
    const only = { level: null, hours: null, cases: false, timeZone: 'UTC' };
    expect(destinationRulesSchema.safeParse({ ...only, summaryAt: '08:00' }).success).toBe(true);
    expect(destinationRulesSchema.safeParse({ ...only, summaryAt: null }).success).toBe(false);
    // What was stored before there was one of the week is of the day (S35).
    expect(destinationRulesSchema.parse({ ...only, summaryAt: '08:00' }).summaryOf).toBe('day');
    const weekly = { ...only, summaryAt: '08:00', summaryOf: 'week' };
    expect(destinationRulesSchema.parse(weekly).summaryOf).toBe('week');
    expect(destinationRulesSchema.safeParse({ ...weekly, summaryOf: 'month' }).success).toBe(false);
  });

  it.each([
    { level: 'severe' },
    { timeZone: 'Lima' },
    { timeZone: '' },
    { summaryAt: '24:00' },
    { summaryAt: '8:00' },
    { hours: { ...rules.hours, days: [] } },
    { hours: { ...rules.hours, days: [0] } },
    { hours: { ...rules.hours, days: [8] } },
    { hours: { ...rules.hours, from: '18:00', to: '09:00' } },
    { hours: { ...rules.hours, from: '09:00', to: '09:00' } },
    { sound: 'bell' },
  ])('is not %o', (wrong) => {
    expect(destinationRulesSchema.safeParse({ ...rules, ...wrong }).success).toBe(false);
  });
});

describe('the address of a webhook', () => {
  it.each([
    'https://example.org/hook',
    'https://example.org:8443/hook?key=1',
    'https://[2001:db8::7]/',
    'http://localhost:9000/',
    'http://127.0.0.1/',
    'http://10.0.0.7/x',
    'http://172.16.0.1/x',
    'http://172.31.255.1/x',
    'http://192.168.1.50:8123/api/webhook/x',
    'http://[::1]:3000/',
    'http://[fd12:3456::1]/',
  ])('can be %s', (url) => {
    expect(webhookAddressSchema.safeParse(url).success).toBe(true);
  });

  it.each([
    'http://example.org/',
    'http://8.8.8.8/',
    'http://172.32.0.1/',
    'http://192.169.1.1/',
    // Written another way it is the same address.
    'http://0xa9fea9fe/',
    'http://2852039166/',
    'https://169.254.169.254/latest/meta-data',
    'https://[fe80::1]/',
    'https://[::ffff:169.254.169.254]/',
    'http://[fd00:ec2::254]/latest/meta-data',
    'https://[fd00:0ec2:0::0254]/',
    'https://user:pass@example.org/',
    'ftp://example.org/',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'example.org',
    '',
  ])('cannot be %s', (url) => {
    expect(webhookAddressSchema.safeParse(url).success).toBe(false);
  });
});

describe('each kind', () => {
  it('takes what its service gives, and not what looks like it', () => {
    const teams = (url: string) => teamsCredentialsSchema.safeParse({ url }).success;
    expect(teams('https://default1.d1.environment.api.powerplatform.com/x?sig=1')).toBe(true);
    // Its port is the one of https, which an address does not keep.
    expect(teams('https://default1.d1.environment.api.powerplatform.com:443/x?sig=1')).toBe(true);
    expect(teams('https://prod-1.westus.logic.azure.com/workflows/x')).toBe(true);
    // The connectors that Microsoft retired in May of 2026.
    expect(teams('https://example.webhook.office.com/webhookb2/x')).toBe(false);
    expect(teams('https://powerplatform.com.evil.example/x')).toBe(false);
    expect(teams('https://evilpowerplatform.com/x')).toBe(false);

    const chat = (chatId: string) => telegramSettingsSchema.safeParse({ chatId }).success;
    expect(['123', '-1001234567890', '@ambar_alerts'].map(chat)).toEqual([true, true, true]);
    expect(['', 'ambar', '@a', '12a', '-'].map(chat)).toEqual([false, false, false, false, false]);
    const token = (text: string) => telegramCredentialsSchema.safeParse({ token: text }).success;
    expect(token(`123456789:AA${'x'.repeat(33)}`)).toBe(true);
    expect(token(`123456789:AA${'x'.repeat(33)}/../sendMessage`)).toBe(false);

    const mail = {
      host: 'smtp.example.org',
      port: 465,
      security: 'tls',
      username: '',
      from: 'ambar@example.org',
      to: ['ana@example.org', 'ana@example.org'],
    };
    expect(emailSettingsSchema.parse(mail).to).toEqual(['ana@example.org']);
    for (const wrong of [
      { to: [] },
      { to: ['Ana <ana@example.org>'] },
      { from: 'ambar@example.org\r\nBcc: x@example.org' },
      { host: 'smtp.example.org/x' },
      { port: 0 },
      { security: 'none' },
      { username: 'a\nb' },
    ]) {
      expect(emailSettingsSchema.safeParse({ ...mail, ...wrong }).success).toBe(false);
    }
    // Where whoever hosts the machine answers is no mail server, however its address is
    // written: a system reads each of these as 169.254.169.254.
    for (const host of ['169.254.169.254', '2852039166', '0xa9fea9fe', '169.254.43518']) {
      expect(emailSettingsSchema.safeParse({ ...mail, host }).success, host).toBe(false);
    }
    // A relay of the office is one.
    for (const host of ['10.0.0.25', '192.168.1.10', 'mail', 'smtp-relay.example.org']) {
      expect(emailSettingsSchema.safeParse({ ...mail, host }).success, host).toBe(true);
    }
  });

  const slack = {
    kind: 'slack',
    name: ' Team ',
    language: 'es',
    rules,
    dashboardUrl: 'https://ambar.example.org/siem//',
    settings: {},
    credentials: { url: 'https://hooks.slack.com/services/T/B/x' },
  };

  it('is written with its own fields and no others', () => {
    expect(destinationCreateBodySchema.parse(slack)).toMatchObject({
      name: 'Team',
      dashboardUrl: 'https://ambar.example.org/siem',
    });
    for (const wrong of [
      { kind: 'sms' },
      { name: 'a\nb' },
      { language: 'fr' },
      { settings: { chatId: '1' } },
      { credentials: {} },
      { dashboardUrl: 'javascript:alert(1)' },
      { dashboardUrl: 'https://ambar.example.org/#x' },
      { enabled: true },
    ]) {
      expect(destinationCreateBodySchema.safeParse({ ...slack, ...wrong }).success).toBe(false);
    }
  });

  it('is changed in something, as one of its kind', () => {
    const change = (body: object) => destinationUpdateBodySchema.safeParse(body).success;
    expect(change({ kind: 'slack', enabled: false })).toBe(true);
    expect(change({ kind: 'slack' })).toBe(false);
    expect(change({ enabled: false })).toBe(false);
    expect(change({ kind: 'telegram', settings: { chatId: '1' } })).toBe(true);
    expect(change({ kind: 'slack', settings: { chatId: '1' } })).toBe(false);
  });
});
