// @vitest-environment node
/** What nginx lets through has to be as much as the API takes (S27): it answers before it does. */
import { MAX_INVENTORY_LENGTH, MAX_LIST_FILE_BYTES } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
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

  it('tells the API who asks in both, because neither has headers of its own', () => {
    expect(server).toContain('proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;');
    for (const text of [location('/api/'), location('~ ^/api/indicators')]) {
      expect(text).toContain('proxy_pass ${API_UPSTREAM};');
      expect(text).not.toContain('proxy_set_header');
    }
  });
});
