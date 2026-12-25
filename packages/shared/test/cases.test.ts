/** What a case takes (S33). */
import { describe, expect, it } from 'vitest';
import {
  MAX_CASE_ALERTS,
  MAX_CASE_TEXT_LENGTH,
  MAX_CASE_TITLE_LENGTH,
  caseActionSchema,
  caseAlertsBodySchema,
  caseChangeSchema,
  caseCloseBodySchema,
  caseCommentBodySchema,
  caseCreateBodySchema,
  caseSchema,
  caseUpdateBodySchema,
  casesQuerySchema,
} from '../src/index.js';

const id = (n: number) => `01930f6e-8a4b-7c2d-9e1f-${n.toString(16).padStart(12, '0')}`;

describe('a case', () => {
  const open = {
    id: id(1),
    number: 1,
    title: 'Somebody got into bastion-01',
    state: 'open',
    level: null,
    owner: null,
    alerts: 0,
    openAlerts: 0,
    waitingActions: 0,
    firstAlertAt: null,
    openedAt: '2026-12-24T10:00:00.000Z',
    openedBy: 'ana',
    closedAt: null,
    closedBy: null,
    resolution: null,
    summary: null,
    updatedAt: '2026-12-24T10:00:00.000Z',
  };

  it('has a number from one, and is open or closed', () => {
    expect(caseSchema.safeParse(open).success).toBe(true);
    for (const wrong of [{ number: 0 }, { state: 'waiting' }, { level: 'severe' }, { title: '' }]) {
      expect(caseSchema.safeParse({ ...open, ...wrong }).success, JSON.stringify(wrong)).toBe(
        false,
      );
    }
  });

  it('is opened with a title of one line, and each alert once', () => {
    expect(
      caseCreateBodySchema.parse({ title: '  A strange mail ', alertIds: [id(1), id(2), id(1)] }),
    ).toEqual({ title: 'A strange mail', alertIds: [id(1), id(2)] });
    expect(caseCreateBodySchema.parse({ title: 'x', ownerId: null })).toEqual({
      title: 'x',
      alertIds: [],
      ownerId: null,
    });
    const many = Array.from({ length: MAX_CASE_ALERTS + 1 }, (_, i) => id(i));
    for (const wrong of [
      {},
      { title: ' \t ' },
      { title: 'two\nlines' },
      { title: 'the other way\u202e round' },
      { title: 'x'.repeat(MAX_CASE_TITLE_LENGTH + 1) },
      { title: 'x', alertIds: many },
      { title: 'x', ownerId: 'ana' },
      { title: 'x', number: 7 },
    ]) {
      expect(caseCreateBodySchema.safeParse(wrong).success).toBe(false);
    }
  });

  it('keeps what somebody writes with its lines, whatever it is', () => {
    const text = 'One line.\n\n<b>Another</b>\tone. — ñ 🏰';
    expect(caseCommentBodySchema.parse({ text: `\n${text} \n` })).toEqual({ text });
    for (const wrong of ['', ' \n', 'x\0', '\ud800', 'x'.repeat(MAX_CASE_TEXT_LENGTH + 1)]) {
      expect(caseCommentBodySchema.safeParse({ text: wrong }).success).toBe(false);
    }
  });

  it('is changed in something, and closed with how it ended and what was done', () => {
    expect(caseUpdateBodySchema.safeParse({ ownerId: null }).success).toBe(true);
    expect(caseUpdateBodySchema.safeParse({}).success).toBe(false);
    expect(caseUpdateBodySchema.safeParse({ state: 'closed' }).success).toBe(false);
    expect(caseAlertsBodySchema.safeParse({ alertIds: [] }).success).toBe(false);
    expect(
      caseCloseBodySchema.safeParse({ resolution: 'benign', summary: 'A planned test.' }).success,
    ).toBe(true);
    for (const wrong of [
      { resolution: 'benign' },
      { summary: 'A planned test.' },
      { resolution: 'fixed', summary: 'x' },
      { resolution: 'benign', summary: ' ' },
    ]) {
      expect(caseCloseBodySchema.safeParse(wrong).success).toBe(false);
    }
  });

  it('is looked for by state, by who has it and by words', () => {
    expect(casesQuerySchema.parse({ state: 'open,closed', owner: 'me', q: ' phone ' })).toEqual({
      state: ['open', 'closed'],
      owner: 'me',
      q: 'phone',
      limit: 50,
    });
    expect(casesQuerySchema.parse({ owner: id(1), limit: '10' })).toEqual({
      owner: id(1),
      limit: 10,
    });
    for (const wrong of [{ state: 'waiting' }, { owner: 'ana' }, { q: ' ' }, { limit: '0' }]) {
      expect(casesQuerySchema.safeParse(wrong).success, JSON.stringify(wrong)).toBe(false);
    }
  });

  it('says each thing that is done in its own words', () => {
    const alerts = { count: 2, first: [{ id: id(1), title: 'A rule' }] };
    for (const action of [
      { kind: 'opened', alerts: 0 },
      { kind: 'comment', text: 'x' },
      { kind: 'added', alerts },
      { kind: 'removed', alerts },
      { kind: 'owner', from: null, to: 'ana' },
      { kind: 'title', from: 'a', to: 'b' },
      { kind: 'closed', resolution: 'benign', summary: 'x', alerts: 2 },
      { kind: 'reopened' },
    ]) {
      expect(caseActionSchema.parse(action)).toEqual(action);
    }
    expect(caseActionSchema.safeParse({ kind: 'deleted' }).success).toBe(false);
    expect(caseChangeSchema.parse({ id: id(1), what: 'closed' })).toEqual({ id: id(1) });
  });
});
