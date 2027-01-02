/**
 * Pure presentation helpers of the S7b redesign: timeline folding, user names, trends,
 * axis widths, urgency order, and the drawn brand: letters, mark and lockup (S49).
 */
import type { Alert, NormalizedEvent } from '@centinela/shared';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { I18nextProvider } from 'react-i18next';
import { describe, expect, it } from 'vitest';
import { CorridorNumber } from '../src/components/brand/CorridorNumber';
import { DIGITS, LETTERS, MARKS, WORDMARK, layout, topOf } from '../src/components/brand/corridor';
import { lockupGeometry } from '../src/components/brand/lockup';
import { Mark } from '../src/components/brand/Mark';
import { TOWER } from '../src/components/brand/mark-paths';
import { Lockup } from '../src/components/brand/Wordmark';
import { displayUser, primaryEntity, userDomains } from '../src/features/alerts/entities';
import { useStory } from '../src/features/alerts/timeline/describe';
import { groupTimeline, whatKey } from '../src/features/alerts/timeline/group';
import { Timeline } from '../src/features/alerts/timeline/Timeline';
import { chartYWidth, countTicks, yAxisWidth } from '../src/features/overview/axis';
import { byUrgency } from '../src/features/overview/urgency';
import { createI18n } from '../src/i18n';
import { levelWeight } from '../src/lib/levels';
import { previousPeriod, trend } from '../src/lib/time-range';

let seq = 0;
function event(overrides: Partial<NormalizedEvent>): NormalizedEvent {
  seq += 1;
  return {
    id: `01930f6e-8a4b-7c2d-9e1f-${String(seq).padStart(12, '0')}`,
    ts: new Date(Date.UTC(2026, 9, 26, 8, 18, seq)).toISOString(),
    ingestedAt: '2026-10-26T09:00:00.000Z',
    source: 'linux_auth',
    host: 'bastion-01',
    logsources: [{ product: 'linux', service: 'sshd' }],
    category: 'authentication',
    action: 'ssh_login',
    outcome: 'failure',
    user: 'deploy',
    srcIp: '203.0.113.77',
    message: `Failed password for deploy from 203.0.113.77 port ${String(40000 + seq)} ssh2`,
    fields: {},
    ...overrides,
  };
}

function alert(overrides: Partial<Alert>): Alert {
  return {
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ruleId: 'r',
    ruleTitle: 'Rule',
    ruleType: 'sigma',
    level: 'medium',
    status: 'new',
    resolution: null,
    note: null,
    dedupKey: 'k',
    groupKey: null,
    host: 'web-01',
    techniques: [],
    tactics: [],
    entities: { ips: [], users: [], hosts: [] },
    firstSeen: '2026-10-26T08:00:00.000Z',
    lastSeen: '2026-10-26T08:00:00.000Z',
    matchedAt: '2026-10-26T08:00:00.000Z',
    count: 1,
    author: null,
    ruleUrl: null,
    license: null,
    createdAt: '2026-10-26T08:00:00.000Z',
    updatedAt: '2026-10-26T08:00:00.000Z',
    ...overrides,
  };
}

describe('timeline folding', () => {
  it('folds consecutive events of the same kind and keeps the order', () => {
    const failures = Array.from({ length: 4 }, () => event({}));
    const success = event({ outcome: 'success', message: 'Accepted password for deploy' });
    const groups = groupTimeline([...failures, success]);
    expect(groups).toHaveLength(2);
    expect(groups[0]?.events).toEqual(failures);
    expect(groups[0]?.first).toBe(failures[0]?.ts);
    expect(groups[0]?.last).toBe(failures[3]?.ts);
    expect(groups[1]?.events).toEqual([success]);
  });

  it('keeps short runs as separate rows', () => {
    const groups = groupTimeline([event({}), event({}), event({ srcIp: '198.51.100.23' })]);
    expect(groups.map((group) => group.events.length)).toEqual([1, 1, 1]);
  });

  it('folds a password spray: one source, many users', () => {
    const spray = ['root', 'admin', 'oracle', 'test'].map((user) => event({ user }));
    expect(groupTimeline(spray)).toHaveLength(1);
  });

  it('does not fold across a different host, action, outcome or source', () => {
    const base = Array.from({ length: 3 }, () => event({}));
    for (const change of [
      { host: 'web-01' },
      { action: 'ssh_invalid_user' },
      { outcome: 'success' as const },
      { srcIp: undefined },
    ]) {
      const groups = groupTimeline([...base, event(change), ...base]);
      expect(groups.map((group) => group.events.length)).toEqual([3, 1, 3]);
    }
  });

  it('names what an event did, with a fallback for unknown actions', () => {
    expect(whatKey({ action: 'ssh_login', outcome: 'failure' })).toBe('signInFailure');
    expect(whatKey({ action: 'ssh_login', outcome: 'success' })).toBe('signInSuccess');
    expect(whatKey({ action: 'http_request', outcome: 'failure' })).toBe('webError');
    expect(whatKey({ action: 'process_start', outcome: 'unknown' })).toBe('processStart');
    expect(whatKey({ action: 'sudo_command_denied', outcome: 'failure' })).toBe('sudoDenied');
    expect(whatKey({ action: 'group_members_set', outcome: 'success' })).toBe('groupMembersSet');
    // What a domain controller writes is a sign-in like any other.
    expect(whatKey({ action: 'kerberos_logon', outcome: 'failure' })).toBe('signInFailure');
    expect(whatKey({ action: 'ntlm_logon', outcome: 'success' })).toBe('signInSuccess');
    // A firewall that does not take more tries is not somebody who tried again.
    expect(whatKey({ action: 'admin_login_blocked', outcome: 'failure' })).toBe('signInBlocked');
    expect(whatKey({ action: 'something_new', outcome: 'unknown' })).toBe('other');
  });

  // Whoever reads only the first line of an alert has to know what worked (S92).
  describe('the first line of an alert', () => {
    function Story(props: {
      alert: Pick<Alert, 'count' | 'ruleType'>;
      events: readonly NormalizedEvent[];
    }) {
      return <p role="note">{useStory()(props.alert, props.events).join('. ')}</p>;
    }
    const told = (
      events: readonly NormalizedEvent[],
      alert: Partial<Pick<Alert, 'count' | 'ruleType'>> = {},
      language: 'en' | 'es' = 'en',
    ): string | null => {
      const { unmount } = render(
        <I18nextProvider i18n={createI18n(language)}>
          <Story alert={{ count: events.length, ruleType: 'sigma', ...alert }} events={events} />
        </I18nextProvider>,
      );
      const { textContent } = screen.getByRole('note');
      unmount();
      return textContent;
    };
    const visit = (outcome: NormalizedEvent['outcome']) =>
      event({ action: 'http_request', category: 'web', outcome, user: undefined });

    it('says the one request that was answered among the ones that were not', () => {
      const [refused, answered] = [visit('failure'), visit('success')];
      expect(told([refused, answered, visit('failure'), visit('failure')])).toBe(
        'Web request that the server answered without an error from 203.0.113.77. ' +
          '3 web requests answered with errors from 203.0.113.77',
      );
      expect(told([refused, answered, visit('failure')], {}, 'es')).toContain(
        'Solicitud web que el servidor respondió sin error',
      );
    });

    it('adds up what comes one between another, and what comes from several machines', () => {
      const tries = Array.from({ length: 8 }, (_, n) =>
        event({ host: n % 2 ? 'web-01' : 'web-02' }),
      );
      expect(told([...tries, event({ outcome: 'success' })])).toBe(
        '8 failed sign-ins from 203.0.113.77 as deploy. ' +
          'Successful sign-in from 203.0.113.77 as deploy',
      );
    });

    it('does not give for the total what was enough for a rule that counts', () => {
      const tries = Array.from({ length: 10 }, () => event({}));
      expect(told(tries, { ruleType: 'correlation', count: 1 })).toBe(
        'At least 10 failed sign-ins from 203.0.113.77 as deploy',
      );
      expect(
        told(
          [...tries, event({ outcome: 'success' })],
          { ruleType: 'correlation', count: 1 },
          'es',
        ),
      ).toBe(
        'Al menos 10 inicios de sesión fallidos desde 203.0.113.77 con la cuenta deploy. ' +
          'Inicio de sesión correcto desde 203.0.113.77 con la cuenta deploy',
      );
      // An alert of one event each counts all of them, and keeps the last hundred.
      expect(told(tries, { count: 250 })).toBe('250 failed sign-ins from 203.0.113.77 as deploy');
    });

    it('names the program of a line that has no kind', () => {
      const line = event({
        action: 'other',
        category: 'other',
        outcome: 'unknown',
        srcIp: undefined,
        user: undefined,
        fields: { 'process.name': 'kernel' },
      });
      expect(told([line, line])).toBe('2 messages of kernel');
      expect(told([line], {}, 'es')).toBe('Mensaje de kernel');
      expect(told([line, { ...line, fields: {} }])).toBe('2 events (other)');
    });
  });

  it('renders a folded group as one sentence that expands to every line', async () => {
    const user = userEvent.setup();
    const failures = Array.from({ length: 12 }, () => event({}));
    render(
      <I18nextProvider i18n={createI18n('en')}>
        <MemoryRouter>
          <Timeline events={[...failures, event({ outcome: 'success' })]} />
        </MemoryRouter>
      </I18nextProvider>,
    );
    expect(screen.getByText('12 failed sign-ins from 203.0.113.77 as deploy')).toBeInTheDocument();
    expect(screen.getByText(/^between .+ and .+$/)).toBeInTheDocument();
    expect(screen.getByText('Successful sign-in from 203.0.113.77 as deploy')).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: 'Open event' })).toHaveLength(1);

    const toggle = screen.getByRole('button', { name: 'Show the 12 events' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await user.click(toggle);
    expect(screen.getByRole('button', { name: 'Hide the 12 events' })).toHaveAttribute(
      'aria-expanded',
      'true',
    );
    expect(screen.getAllByRole('link', { name: 'Open event' })).toHaveLength(13);
  });

  it('counts the users of a spray instead of naming one', () => {
    render(
      <I18nextProvider i18n={createI18n('es')}>
        <MemoryRouter>
          <Timeline events={['root', 'admin', 'oracle'].map((user) => event({ user }))} />
        </MemoryRouter>
      </I18nextProvider>,
    );
    expect(
      screen.getByText('3 inicios de sesión fallidos desde 203.0.113.77 para 3 usuarios'),
    ).toBeInTheDocument();
  });

  it('says which service somebody asked a domain controller for, and from where', () => {
    const asked = (service: string) =>
      event({
        action: 'kerberos_service_ticket',
        outcome: 'success',
        user: 'ana.torres',
        srcIp: '10.0.0.12',
        fields: { ServiceName: service },
      });
    render(
      <I18nextProvider i18n={createI18n('en')}>
        <MemoryRouter>
          <Timeline events={[asked('sql-01'), asked('-')]} />
        </MemoryRouter>
      </I18nextProvider>,
    );
    const from = 'from 10.0.0.12 as ana.torres';
    expect(screen.getByText(`Access to sql-01 requested ${from}`)).toBeInTheDocument();
    expect(screen.getByText(`Access to a service requested ${from}`)).toBeInTheDocument();
  });

  it('says what somebody did in a firewall, and from where (S64)', () => {
    const changed = (fields: Record<string, string>) =>
      event({
        action: 'config_change',
        outcome: 'success',
        user: 'admin',
        fields: { cfgpath: 'system.admin', ...fields },
      });
    const opened = event({ action: 'vpn_tunnel_up', outcome: 'success', user: 'ana.torres' });
    render(
      <I18nextProvider i18n={createI18n('es')}>
        <MemoryRouter>
          <Timeline
            events={[
              changed({ action: 'Add', cfgobj: 'respaldo' }),
              opened,
              changed({ action: 'Edit', cfgobj: 'soporte' }),
              opened,
              changed({ action: 'Delete', cfgobj: 'luis' }),
              opened,
              changed({ action: 'Edit', cfgpath: 'vpn.ssl.settings' }),
            ]}
          />
        </MemoryRouter>
      </I18nextProvider>,
    );
    const from = 'desde 203.0.113.77 con la cuenta admin';
    for (const what of [
      'respaldo agregado a system.admin en el firewall',
      'soporte cambiado en system.admin del firewall',
      'luis borrado de system.admin en el firewall',
      'Cambio en vpn.ssl.settings del firewall',
    ]) {
      expect(screen.getByText(`${what} ${from}`)).toBeInTheDocument();
    }
    expect(
      screen.getAllByText('Conexión de VPN abierta desde 203.0.113.77 con la cuenta ana.torres'),
    ).toHaveLength(3);
  });
});

describe('a MikroTik', () => {
  it('says what somebody changed in it with its own words (S66)', () => {
    const changed = event({
      action: 'config_change',
      outcome: 'success',
      user: 'ana.torres',
      fields: { 'mikrotik.change': 'user soporte added' },
    });
    const flagged = event({ action: 'config_flagged', outcome: 'unknown' });
    for (const [language, change, sign] of [
      [
        'es',
        'Cambio en el router («user soporte added») desde 203.0.113.77 con la cuenta ana.torres',
        /^El router encontró en sí mismo señales de un ataque/,
      ],
      [
        'en',
        'Change in the router (“user soporte added”) from 203.0.113.77 as ana.torres',
        /^The router found signs of an attack in itself/,
      ],
    ] as const) {
      const { unmount } = render(
        <I18nextProvider i18n={createI18n(language)}>
          <MemoryRouter>
            <Timeline events={[changed, flagged]} />
          </MemoryRouter>
        </I18nextProvider>,
      );
      expect(screen.getByText(change)).toBeInTheDocument();
      expect(screen.getByText(sign)).toBeInTheDocument();
      unmount();
    }
  });
});

describe('user names', () => {
  it('shows Windows users as DOMAIN\\name and others as the bare name', () => {
    expect(displayUser({ user: 'm.condori', fields: { 'user.domain': 'ANDES' } })).toBe(
      'ANDES\\m.condori',
    );
    expect(displayUser({ user: 'deploy', fields: {} })).toBe('deploy');
    expect(displayUser({ user: 'x', fields: { 'user.domain': '' } })).toBe('x');
    expect(displayUser({ user: undefined, fields: { 'user.domain': 'ANDES' } })).toBeUndefined();
  });

  it('maps alert users to their domain from the linked events', () => {
    const names = userDomains([
      event({ user: 'm.condori', fields: { 'user.domain': 'ANDES' } }),
      event({ user: 'deploy' }),
    ]);
    expect(names.get('m.condori')).toBe('ANDES\\m.condori');
    expect(names.get('deploy')).toBe('deploy');
  });

  it('picks a user before an IP to name who is behind an alert', () => {
    expect(
      primaryEntity(alert({ entities: { ips: ['1.2.3.4'], users: ['ana'], hosts: [] } })),
    ).toBe('ana');
    expect(primaryEntity(alert({ entities: { ips: ['1.2.3.4'], users: [], hosts: [] } }))).toBe(
      '1.2.3.4',
    );
  });
});

describe('overview helpers', () => {
  it('compares with the period of the same length right before', () => {
    expect(
      previousPeriod({ from: '2026-10-26T00:00:00.000Z', to: '2026-10-27T00:00:00.000Z' }),
    ).toEqual({
      from: '2026-10-25T00:00:00.000Z',
      to: '2026-10-26T00:00:00.000Z',
    });
    const now = Date.parse('2026-10-27T12:00:00.000Z');
    expect(previousPeriod({ from: '2026-10-27T11:00:00.000Z' }, now)).toEqual({
      from: '2026-10-27T10:00:00.000Z',
      to: '2026-10-27T11:00:00.000Z',
    });
  });

  it('describes a trend, and refuses to compare with nothing', () => {
    expect(trend(112, 100)).toEqual({ kind: 'up', percent: 12, difference: 12 });
    expect(trend(93, 100)).toEqual({ kind: 'down', percent: 7, difference: 7 });
    expect(trend(5, 5)).toEqual({ kind: 'same' });
    expect(trend(5, 0)).toEqual({ kind: 'none' });
  });

  it('marks the y axis at zero, half and a round top at or above the highest count', () => {
    expect(countTicks(0)).toEqual([0, 1]);
    expect(countTicks(1)).toEqual([0, 1]);
    expect(countTicks(2)).toEqual([0, 1, 2]);
    expect(countTicks(3)).toEqual([0, 2, 4]);
    expect(countTicks(13)).toEqual([0, 8, 16]);
    expect(countTicks(4518)).toEqual([0, 2500, 5000]);
    for (let max = 2; max < 5000; max += 7) {
      const [zero = -1, half = 0, top = 0] = countTicks(max);
      expect(zero).toBe(0);
      expect(Number.isInteger(half), String(max)).toBe(true);
      expect(top, String(max)).toBe(half * 2);
      expect(top, String(max)).toBeGreaterThanOrEqual(max);
      // Never so tall that the bars look small.
      expect(top, String(max)).toBeLessThanOrEqual(max * 2);
    }
  });

  it('gives a chart the y axis its own marks need', () => {
    const number = (value: number) => value.toLocaleString('en-US');
    const point = (count: number) => [{ count }];
    expect(chartYWidth(point(4518), number)).toBe(yAxisWidth(['5,000']));
    expect(chartYWidth([], number)).toBe(yAxisWidth(['1']));
  });

  it('sizes the y axis for its longest label', () => {
    expect(yAxisWidth(['6,000'])).toBeGreaterThanOrEqual(5 * 7);
    expect(yAxisWidth(['64,213'])).toBeGreaterThan(yAxisWidth(['12']));
    expect(yAxisWidth([])).toBeGreaterThan(0);
  });

  it('orders alerts most severe first, then newest first', () => {
    const older = alert({ id: 'a', level: 'high', matchedAt: '2026-10-26T08:00:00.000Z' });
    const newer = alert({ id: 'b', level: 'high', matchedAt: '2026-10-26T09:00:00.000Z' });
    const critical = alert({ id: 'c', level: 'critical', matchedAt: '2026-10-25T08:00:00.000Z' });
    const low = alert({ id: 'd', level: 'low', matchedAt: '2026-10-27T08:00:00.000Z' });
    expect(byUrgency([older, low, newer, critical]).map((a) => a.id)).toEqual(['c', 'b', 'a', 'd']);
    expect(levelWeight('informational')).toBe(1);
    expect(levelWeight('critical')).toBe(5);
  });
});

describe('brand', () => {
  it('draws every character a formatted number can contain', () => {
    for (const char of '0123456789') expect(DIGITS[char]).toBeDefined();
    expect(MARKS[',']).toBeDefined();
    expect(MARKS['.']).toBeDefined();
    for (const char of 'centinela') expect(LETTERS[char]).toBeDefined();
    expect(LETTERS.i?.dot).toBeDefined();
  });

  it('draws the wordmark Ámbar with one precomposed Á and its accent', () => {
    expect([...WORDMARK]).toEqual(['\u00C1', 'm', 'b', 'a', 'r']);
    expect(WORDMARK).toBe(WORDMARK.normalize('NFC'));
    for (const char of WORDMARK) expect(LETTERS[char]).toBeDefined();
    expect(LETTERS['\u00C1']?.accent).toHaveLength(4);
    // The accent rises above the ascender; the tittle of the i does not.
    expect(topOf(WORDMARK, LETTERS)).toBe(-2.4);
    expect(topOf('centinela', LETTERS)).toBe(0);
  });

  it('makes the tower exactly as tall as the word with its accent', () => {
    const lockup = lockupGeometry();
    const [, , boxWidth, boxHeight] = TOWER.box;
    expect(lockup.towerY).toBeCloseTo(lockup.top, 9);
    expect(lockup.towerY + boxHeight * lockup.towerScale).toBeCloseTo(7, 9);
    expect(lockup.towerX).toBeCloseTo(8.5 * lockup.towerScale, 9);
    expect(lockup.wordX).toBeCloseTo(boxWidth * lockup.towerScale + 2, 9);
    expect(lockup.width).toBeCloseTo(lockup.wordX + layout(WORDMARK, LETTERS).width, 9);
  });

  it('names the lockup in text and hides the drawing from screen readers', () => {
    const i18n = createI18n('es');
    const { container } = render(
      <I18nextProvider i18n={i18n}>
        <Lockup />
      </I18nextProvider>,
    );
    expect(screen.getByText('Ámbar')).toHaveClass('sr-only');
    expect(container.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
    expect(container.querySelectorAll('polygon')).toHaveLength(1);
  });

  it('lays out glyphs with tracking and gives unknown characters a gap', () => {
    const { items, width } = layout('10', DIGITS);
    expect(items.map((item) => item.x)).toEqual([0, 4.9]);
    expect(width).toBe(8.9);
    expect(layout('1 0', DIGITS).items).toHaveLength(3);
  });

  it('keeps a drawn number readable as text', () => {
    const { container } = render(<CorridorNumber text="64,213" />);
    expect(screen.getByText('64,213')).toHaveClass('sr-only');
    expect(container.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
  });

  it('draws the mark in colour or in one colour', () => {
    const { container, rerender } = render(<Mark title="Ámbar" />);
    expect(screen.getByRole('img', { name: 'Ámbar' })).toBeInTheDocument();
    expect(container.querySelectorAll('path')).toHaveLength(2);
    expect(container.querySelector('svg')).toHaveAttribute('viewBox', '-8.5 0 20.5 22');
    rerender(<Mark mono />);
    for (const shape of container.querySelectorAll('path')) {
      expect(shape).toHaveAttribute('fill', 'currentColor');
    }
  });

  it('switches to the drawing made for 16 px at small sizes', () => {
    const { container, rerender } = render(<Mark size={16} />);
    expect(container.querySelector('svg')).toHaveAttribute('viewBox', '0 0 16 16');
    expect(container.querySelector('svg')).toHaveAttribute('width', '16');
    rerender(<Mark size={44} />);
    expect(container.querySelector('svg')).toHaveAttribute('width', String((44 * 20.5) / 22));
  });
});
