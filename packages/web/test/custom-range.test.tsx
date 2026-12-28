import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { fromLocalInput } from '../src/lib/time-range';
import { currentSearch, renderApp } from './render';

const HOUR = 60 * 60 * 1000;

describe('a range of one’s own (S71)', () => {
  it('starts where the period on the page does, and can be used at once', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/alerts?range=7d', language: 'en' });
    await user.selectOptions(await screen.findByLabelText('Time range'), 'Custom range');

    // An empty date looks like today's in Safari, and the button did nothing.
    const from = screen.getByLabelText<HTMLInputElement>('From');
    const start = Date.parse(fromLocalInput(from.value) ?? '');
    expect(Math.abs(Date.now() - 7 * 24 * HOUR - start)).toBeLessThan(HOUR);
    expect(screen.getByLabelText('To (empty: now)')).toHaveValue('');

    await user.click(screen.getByRole('button', { name: 'Apply range' }));
    expect(currentSearch(router).get('from')).toBe(new Date(start).toISOString());
    expect(currentSearch(router).get('to')).toBeNull();
    expect(currentSearch(router).get('range')).toBeNull();
  });

  it('keeps the dates that were written when it is chosen again', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/alerts?from=2026-12-01T10:00:00.000Z', language: 'en' });
    const from = await screen.findByLabelText<HTMLInputElement>('From');
    const written = from.value;
    await user.selectOptions(screen.getByLabelText('Time range'), 'Last hour');
    await user.selectOptions(screen.getByLabelText('Time range'), 'Custom range');
    expect(screen.getByLabelText('From')).toHaveValue(written);
  });
});
