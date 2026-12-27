// @vitest-environment node
/** What nginx lets through has to be as much as the API takes (S27): it answers before it does. */
import { MAX_INVENTORY_LENGTH, MAX_LIST_FILE_BYTES } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import dockerfile from '../Dockerfile?raw';
import template from '../nginx/default.conf.template?raw';

const [server = '', ...locations] = template.split(/^ {4}location /m);
const location = (start: string) => locations.find((text) => text.startsWith(start)) ?? '';
const mostOf = (text: string) =>
  Number(/client_max_body_size (\d+)m;/.exec(text)?.[1] ?? Number.NaN) * 1024 * 1024;

describe('nginx', () => {
  it('lets a whole inventory through, whose letters can take four bytes each', () => {
    expect(mostOf(server)).toBeGreaterThan(MAX_INVENTORY_LENGTH * 4);
    expect(location('/api/')).not.toContain('client_max_body_size');
  });

  it('lets a list of threats through, and hands it over as it comes', () => {
    const list = location('~ ^/api/indicators');
    expect(mostOf(list)).toBeGreaterThan(MAX_LIST_FILE_BYTES);
    expect(list).toContain('proxy_request_buffering off;');
    const [, pattern = ''] = /^~ (\S+) /.exec(list) ?? [];
    const lists = '/api/indicators/lists';
    const id = '01a1c0de-0000-7000-8000-000000000001';
    expect(new RegExp(pattern).test(`${lists}/${id}/file`)).toBe(true);
    for (const other of [lists, `${lists}/${id}`, `${lists}/${id}/file/x`, '/api/ingest']) {
      expect(new RegExp(pattern).test(other), other).toBe(false);
    }
  });

  it('lets through a delivery that somebody made long, and hands it over as it comes (S69)', () => {
    const deliveries = location('= /api/ingest ');
    // One of 32,000,000 random bytes, as long as anybody wants it in a journal of 128 MB, went as
    // 47,409,308 once Fluent Bit had written it as JSON and compressed it.
    expect(mostOf(deliveries)).toBeGreaterThan((47_409_308 / 32_000_000) * 128 * 1024 * 1024);
    expect(deliveries).toContain('proxy_request_buffering off;');
  });

  it('writes that a provider sent somebody back, and not with which code (S61)', () => {
    const back = location('= /api/auth/login/provider/return ');
    expect(back).toContain('access_log /var/log/nginx/access.log without_question;');
    const [, format = ''] = /^log_format without_question ([^;]+);/m.exec(server) ?? [];
    expect(format).toContain('$request_method $uri $server_protocol');
    // `$request` and `$request_uri` have the question, and `$http_referer` can have one.
    expect(format).not.toMatch(/\$request[^_]|\$request_uri|\$args|\$query_string|\$http_referer/);
  });

  it('tells the API who asks in all of them, because none has headers of its own', () => {
    expect(server).toContain('proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;');
    for (const start of [
      '/api/',
      '= /api/ingest ',
      '= /api/auth/login/provider/return ',
      '~ ^/api/indicators',
    ]) {
      const text = location(start);
      expect(text).toContain('proxy_pass $api;');
      expect(text).not.toContain('proxy_set_header');
    }
  });

  it('asks again where the API is, whose address changes when its container is made again (S65)', () => {
    // A name that is written in `proxy_pass` is looked up once, when nginx starts.
    expect(server).toContain('set $api ${API_UPSTREAM};');
    expect(template.match(/proxy_pass [^;]+;/g)).toEqual(Array(4).fill('proxy_pass $api;'));
    const [, resolvers, seconds] = /resolver (\S+) valid=(\d+)s;/.exec(server) ?? [];
    expect(resolvers).toBe('${NGINX_LOCAL_RESOLVERS}');
    expect(Number(seconds)).toBeLessThanOrEqual(10);
    // The image fills it only when it is asked to.
    expect(dockerfile).toContain('NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1');
  });
});
