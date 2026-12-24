/** Rules that are written in the dashboard (S30): the requests about them and their hooks. */
import {
  RULE_REFUSALS,
  ruleCheckSchema,
  ruleDraftSchema,
  ruleMetaSchema,
  ruleTrySchema,
  ruleVersionsSchema,
  type RuleRefusal,
  type RuleTryBody,
} from '@centinela/shared';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef } from 'react';
import { z } from 'zod';
import { ApiError, apiRequest } from '../../../api/client';
import { queryKeys } from '../../../api/hooks';
import { huntKey } from '../hunt';
import { useSettled } from '../../../lib/use-settled';

const path = (id: string) => `/rules/${encodeURIComponent(id)}`;

/** What a new rule begins with: another rule, an event, or neither. */
export interface DraftFrom {
  from?: string;
  event?: string;
}

/** The text that a new rule begins with. Each answer has an id of its own, so it is asked once. */
export function useDraft(from: DraftFrom, language: string) {
  return useQuery({
    queryKey: ['rule-draft', from],
    queryFn: ({ signal }) =>
      apiRequest('/rules/new', ruleDraftSchema, { params: { ...from, language }, signal }),
    staleTime: Infinity,
    gcTime: 0,
  });
}

/** Typing asks once it stops for this long. */
export const CHECK_DELAY_MS = 500;

/** What is wrong with the text of a rule, and what it says when nothing is. */
export function useRuleCheck(source: string, id: string | undefined, on: boolean) {
  const asked = useSettled(source, CHECK_DELAY_MS);
  const query = useQuery({
    queryKey: ['rule-check', id ?? null, asked],
    queryFn: ({ signal }) =>
      apiRequest('/rules/check', ruleCheckSchema, {
        method: 'POST',
        json: { source: asked, ...(id === undefined ? {} : { id }) },
        signal,
      }),
    placeholderData: keepPreviousData,
    enabled: on && asked.trim() !== '',
  });
  return {
    ...query,
    /** The answer is for what is written now. */
    current: asked === source && query.data !== undefined && !query.isPlaceholderData,
  };
}

/** Tries the text of a rule; asking again leaves the one before it. */
export function useTryRule() {
  const last = useRef<AbortController>(null);
  useEffect(() => () => last.current?.abort(), []);
  return useMutation({
    mutationFn: (body: RuleTryBody) => {
      last.current?.abort();
      last.current = new AbortController();
      return apiRequest('/rules/try', ruleTrySchema, {
        method: 'POST',
        json: body,
        signal: last.current.signal,
      });
    },
  });
}

export function useRuleVersions(id: string) {
  return useQuery({
    queryKey: ['rule-versions', id],
    queryFn: ({ signal }) => apiRequest(`${path(id)}/versions`, ruleVersionsSchema, { signal }),
  });
}

/** What the other pages say of the rules, once one of them is another or is not there. */
const SAID_ELSEWHERE = [['rules', 'list'], ['attack'], ['exceptions'], ['auth', 'audit']];
/** What the page of a rule says of it. */
const saidOf = (id: string) => [queryKeys.rule(id), ['rule-versions', id], huntKey(id)];

/** Keeps a new rule, or another text of one that is there, over the version that was read. */
export function useSaveRule(id: string | undefined) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ source, version }: { source: string; version: number | null }) =>
      id === undefined || version === null
        ? apiRequest('/rules', ruleMetaSchema, { method: 'POST', json: { source } })
        : apiRequest(path(id), ruleMetaSchema, { method: 'PUT', json: { source, version } }),
    onSuccess: (rule) =>
      Promise.all(
        [...SAID_ELSEWHERE, ...saidOf(rule.id)].map((queryKey) =>
          queryClient.invalidateQueries({ queryKey }),
        ),
      ),
    onError: (error) => {
      const read = (keys: ReadonlyArray<readonly unknown[]>) =>
        Promise.all(keys.map((queryKey) => queryClient.invalidateQueries({ queryKey })));
      // What is wrong with the text now, or what it would be written over.
      if (error instanceof ApiError && error.status === 400) return read([['rule-check']]);
      if (id !== undefined && refusalOf(error)?.why === 'changed') return read(saidOf(id));
      return undefined;
    },
  });
}

export function useDeleteRule(id: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => apiRequest(path(id), z.undefined(), { method: 'DELETE' }),
    onSuccess: () => {
      // Its page is the one that asks for it: there is nothing to read again before it goes.
      for (const queryKey of saidOf(id)) {
        void queryClient.invalidateQueries({ queryKey, refetchType: 'none' });
      }
      for (const queryKey of SAID_ELSEWHERE) void queryClient.invalidateQueries({ queryKey });
    },
  });
}

export interface Refusal {
  why: RuleRefusal;
  /** The other rules that it is because of, when it is. */
  titles: string[];
}

/** Why a change was refused; null when it is another error. */
export function refusalOf(error: unknown): Refusal | null {
  if (!(error instanceof ApiError) || error.status !== 409) return null;
  const errors = error.problem?.errors ?? [];
  const why = RULE_REFUSALS.find((refusal) => refusal === errors[0]?.path);
  return why === undefined ? null : { why, titles: errors.map(({ message }) => message) };
}
