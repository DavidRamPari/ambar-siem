import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { HOSTILE } from '../src/mocks/fixtures/build';
import { mockDb } from '../src/mocks/handlers';
import { violations } from './axe';
import { renderApp } from './render';

/** No element was created from log content: only the app's own markup exists. */
function expectNoInjectedElements(container: HTMLElement) {
  expect(container.querySelector('script')).toBeNull();
  expect(container.querySelector('img')).toBeNull();
  expect(container.querySelector('[onerror]')).toBeNull();
}

describe('attacker-controlled strings render as text', () => {
  it('in the events table and the event drawer', async () => {
    const event = mockDb().events.find((e) => e.message.includes(HOSTILE.script));
    if (!event) throw new Error('fixture missing');
    const { container } = renderApp({ path: `/events?q=script&event=${event.id}`, language: 'en' });
    const dialog = await screen.findByRole('dialog', { name: 'Event detail' });
    expect(await within(dialog).findByText(event.message)).toBeInTheDocument();
    expect(within(dialog).getAllByText(`q=${HOSTILE.script}`).length).toBeGreaterThan(0);
    expect(within(dialog).getAllByText(HOSTILE.img).length).toBeGreaterThan(0);
    const table = await screen.findByRole('table', { name: /Events, newest first/ });
    // The table shows the useful part of the line, which holds the same script.
    const row = table.querySelector<HTMLElement>(`[data-row-id="${event.id}"]`);
    expect(row).toHaveTextContent(`200 GET /search?q=${HOSTILE.script}`);
    expectNoInjectedElements(container);
  });

  it('in alert entities and the alert timeline', async () => {
    const alert = mockDb().alerts.find((a) => a.entities.users.includes(HOSTILE.img));
    if (!alert) throw new Error('fixture missing');
    const { container } = renderApp({ path: `/alerts/${alert.id}`, language: 'en' });
    expect(await screen.findByRole('link', { name: HOSTILE.img })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: HOSTILE.sqli })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: HOSTILE.script })).toBeInTheDocument();
    // Folded timeline groups hold the raw lines; open them all, then look for the line.
    const user = userEvent.setup();
    for (const button of screen.queryAllByRole('button', { name: /^Show the/ })) {
      await user.click(button);
    }
    expect(
      screen.getAllByText((text) => text.includes(`Failed password for ${HOSTILE.script} from`))
        .length,
    ).toBe(1);
    expectNoInjectedElements(container);
  });

  it('in a request of 40,000 characters without breaking the layout', async () => {
    const event = mockDb().events.find((e) => e.message.length === 8192);
    if (!event) throw new Error('fixture missing');
    renderApp({ path: `/events?event=${event.id}`, language: 'en' });
    const dialog = await screen.findByRole('dialog', { name: 'Event detail' });
    expect(await within(dialog).findByText(/The first 8,192 characters of the line/)).toBeVisible();
    const raw = within(dialog).getByLabelText('Raw message');
    expect(raw.textContent).toHaveLength(8192);
    // A line with no spaces still breaks inside the box.
    expect(raw).toHaveClass('whitespace-pre-wrap', '[overflow-wrap:anywhere]');
    // A field has four times that, in a box that scrolls and that a keyboard gets to (S70).
    const path = within(dialog).getByRole('region', { name: 'cs-uri-stem' });
    expect(path.textContent).toHaveLength(32_767);
    expect(path).toHaveAttribute('tabindex', '0');
    expect(within(dialog).getAllByText('Length: 32,767 characters').length).toBeGreaterThan(0);
    expect(within(dialog).getByText(/it was too long to be kept whole/)).toBeVisible();
    expect(await violations()).toEqual([]);
  });

  it('in the SQL injection payload of an event', async () => {
    const { container } = renderApp({ path: '/events?q=%22OR+1%3D1%22', language: 'en' });
    const table = await screen.findByRole('table', { name: /Events, newest first/ });
    expect(
      within(table).getByText((text) => text.includes(`id=1${HOSTILE.sqli}`)),
    ).toBeInTheDocument();
    expectNoInjectedElements(container);
  });
});
