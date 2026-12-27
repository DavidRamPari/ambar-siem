/** Characters that are not seen, or that turn others around, in what a log says (S55). */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import {
  hideAgain,
  hideAgainInPath,
  readShown,
  showHidden,
  toSend,
} from '../src/lib/hidden-characters';
import { mockDb } from '../src/mocks/handlers';
import { renderApp } from './render';
import { server } from './setup';

const OVERRIDE = '\u202e';
const ZERO_WIDTH = '\u200b';

describe('what is not seen', () => {
  it.each([
    ['turned around', `factura${OVERRIDE}fdp.exe`, 'factura‹U+202E›fdp.exe'],
    ['a second host', `ws-0142${ZERO_WIDTH}`, 'ws-0142‹U+200B›'],
    ['a letter that is empty', '\u3164', '‹U+3164›'],
    ['an escape of a terminal', '\u001b[2Jclean', '‹U+001B›[2Jclean'],
    ['a tag', 'admin\u{e0061}', 'admin‹U+E0061›'],
    ['a joiner at the end', 'admin\u200d', 'admin‹U+200D›'],
    ['a selector after a letter', 'admin\ufe0f', 'admin‹U+FE0F›'],
    ['two together', `a${OVERRIDE}\u2066b`, 'a‹U+202E›‹U+2066›b'],
  ])('is written out: %s', (_what, text, shown) => {
    expect(showHidden(text)).toBe(shown);
    expect(hideAgain(shown)).toBe(text);
  });

  it.each([
    ['a line of a log', 'Failed password for root from 203.0.113.9\tport 22\r\nand another'],
    ['Spanish', '¿Quién entró? Señor Núñez, a las 3 °C'],
    ['an emoji of several parts', '👩\u200d💻 ⚠\ufe0f 👍🏽'],
    ['Persian, with a joiner that it needs', 'می\u200cخواهم'],
    ['Hindi', 'क्\u200dष'],
    ['Hebrew', 'שלום'],
  ])('is not what a text needs: %s', (_what, text) => {
    expect(showHidden(text)).toBe(text);
  });

  it('is written out in every text of an answer, and in the names of its fields', () => {
    const json = JSON.stringify({ [`a${ZERO_WIDTH}`]: [{ user: `x${OVERRIDE}y` }, 3, null, '\b'] });
    expect(readShown(json)).toEqual({ 'a‹U+200B›': [{ user: 'x‹U+202E›y' }, 3, null, '‹U+0008›'] });
    expect(toSend(readShown(json))).toEqual(JSON.parse(json));
    expect(readShown('{"path":"C:\\\\bin","n":1}')).toEqual({ path: 'C:\\bin', n: 1 });
  });

  it('is told apart from a text that looks like it', () => {
    const literal = 'admin‹U+200B›';
    expect(showHidden(literal)).toBe('admin‹U+2039›U+200B›');
    expect(hideAgain(showHidden(literal))).toBe(literal);
    // Nor does what is written out twice become the character.
    expect(hideAgain(showHidden(showHidden(literal)))).toBe(showHidden(literal));
    expect(readShown(JSON.stringify({ literal }))).toEqual({ literal: 'admin‹U+2039›U+200B›' });
    // Marks that are nothing of this are left as they are.
    for (const text of ['‹nom›', '‹U+0041›', '‹U+', '‹U+200B']) expect(showHidden(text)).toBe(text);
  });

  it('comes back whole, whatever a text has', () => {
    const pieces = [
      ...['a', '‹', '›', 'U+', '200B', '202E', '2039', '‹U+200B›', '‹U+2039›', ' ', '\\'],
      ...[OVERRIDE, ZERO_WIDTH, '\u200d', '\ufe0f', '👩', 'ی', '\u0000', '\u{e0061}', '\ud83d'],
    ];
    let seed = 7;
    const next = (below: number) => (seed = (seed * 48_271) % 2_147_483_647) % below;
    for (let i = 0; i < 20_000; i += 1) {
      const text = Array.from({ length: 1 + next(7) }, () => pieces[next(pieces.length)]).join('');
      const shown = showHidden(text);
      if (hideAgain(shown) !== text) throw new Error(`${JSON.stringify(text)} → ${shown}`);
    }
  });

  it('is only put back when it is one of them', () => {
    expect(hideAgain('‹U+0041› ‹U+202› ‹U+110000›')).toBe('‹U+0041› ‹U+202› ‹U+110000›');
    const path = `/entities/host/${encodeURIComponent('‹U+202E›tsoh')}`;
    expect(hideAgainInPath(path)).toBe(`/entities/host/${encodeURIComponent(`${OVERRIDE}tsoh`)}`);
  });
});

describe('a name with one of them in the dashboard', () => {
  const NAME = `factura${OVERRIDE}fdp.exe`;
  const SHOWN = 'factura‹U+202E›fdp.exe';

  /** An alert about a user with that name, and what the dashboard asks the server for. */
  function strange() {
    const alert = mockDb().alerts.find(({ status, ruleType }) => {
      return status === 'new' && ruleType === 'sigma';
    });
    if (!alert) throw new Error('no alert');
    alert.entities = { ...alert.entities, users: [NAME] };
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      asked.push(decodeURIComponent(request.url.replaceAll('+', ' ')));
    });
    return { alert, asked };
  }

  it('is shown as it was written, and leads to what is about it', async () => {
    const { alert, asked } = strange();
    const user = userEvent.setup();
    renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
    const link = await screen.findByRole('link', { name: SHOWN });
    expect(document.body.textContent).not.toContain(OVERRIDE);
    await user.click(link);
    expect(await screen.findByRole('heading', { level: 1, name: SHOWN })).toBeVisible();
    await waitFor(() => expect(asked.some((url) => url.endsWith(`/user/${NAME}`))).toBe(true));
    expect(asked.some((url) => url.includes('U+202E'))).toBe(false);
  });

  it('is what the list is narrowed by', async () => {
    const { alert } = strange();
    const query = new URLSearchParams({ range: '30d', user: SHOWN }).toString();
    renderApp({ path: `/alerts?${query}`, language: 'en' });
    const table = await screen.findByRole('table', { name: /^Alerts, newest first/ });
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(2));
    const rows = within(table).getAllByRole('row');
    expect(rows[1]).toHaveAttribute('data-row-id', alert.id);
  });
});
