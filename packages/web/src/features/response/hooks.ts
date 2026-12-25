/** Tasks of a case and actions (S36): the requests and their hooks. */
import {
  actionCreatedSchema,
  actionListSchema,
  caseDetailSchema,
  caseGuidesSchema,
  destinationTestSchema,
  type ActionCreateBody,
  type ActionUpdateBody,
  type CaseTaskUpdateBody,
  type CaseTasksBody,
  type PlaybookLanguage,
  type RunCreateBody,
} from '@centinela/shared';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { apiRequest } from '../../api/client';
import { useCaseChanged } from '../cases/hooks';

const ACTIONS = ['actions'] as const;

/** What the guides of the rules of a case say to do. */
export function useCaseGuides(id: string, lang: PlaybookLanguage) {
  return useQuery({
    queryKey: ['cases', 'guides', id, lang],
    queryFn: ({ signal }) =>
      apiRequest(`/cases/${id}/guides`, caseGuidesSchema, { params: { lang }, signal }),
    // Which steps are tasks already changes with each one that is added.
    staleTime: 0,
  });
}

/** What is said of the tasks and of the actions of one case. Each answers with the whole case. */
export function useCaseResponse(id: string) {
  const changed = useCaseChanged();
  const onSuccess = (detail: z.infer<typeof caseDetailSchema>) => void changed(detail);
  const send = (path: string, json: unknown, method: 'POST' | 'PATCH' = 'POST') =>
    apiRequest(`/cases/${id}/${path}`, caseDetailSchema, { method, json });
  return {
    addTasks: useMutation({ mutationFn: (body: CaseTasksBody) => send('tasks', body), onSuccess }),
    changeTask: useMutation({
      mutationFn: ({ task, ...body }: CaseTaskUpdateBody & { task: string }) =>
        send(`tasks/${task}`, body, 'PATCH'),
      onSuccess,
    }),
    ask: useMutation({ mutationFn: (body: RunCreateBody) => send('runs', body), onSuccess }),
    approve: useMutation({
      mutationFn: (run: string) => send(`runs/${run}/approve`, {}),
      onSuccess,
    }),
    reject: useMutation({
      mutationFn: ({ run, note }: { run: string; note: string | null }) =>
        send(`runs/${run}/reject`, { note }),
      onSuccess,
    }),
  };
}

export function useActions() {
  return useQuery({
    queryKey: [...ACTIONS, 'list'],
    queryFn: ({ signal }) => apiRequest('/actions', actionListSchema, { signal }),
  });
}

/** Each change is in the audit log too. */
function useChanged() {
  const queryClient = useQueryClient();
  return () =>
    Promise.all(
      [ACTIONS, ['auth', 'audit']].map((queryKey) => queryClient.invalidateQueries({ queryKey })),
    );
}

/** The address of a program and the key of its signatures are forgotten with their form. */
const FORGET = { gcTime: 0 } as const;

export function useAddAction() {
  const changed = useChanged();
  return useMutation({
    ...FORGET,
    mutationFn: (json: ActionCreateBody) =>
      apiRequest('/actions', actionCreatedSchema, { method: 'POST', json }),
    onSuccess: changed,
  });
}

export function useChangeAction(id: string) {
  const changed = useChanged();
  return useMutation({
    ...FORGET,
    mutationFn: (json: ActionUpdateBody) =>
      apiRequest(`/actions/${id}`, actionCreatedSchema, { method: 'PATCH', json }),
    onSuccess: changed,
  });
}

export function useDeleteAction(id: string) {
  const changed = useChanged();
  return useMutation({
    mutationFn: () => apiRequest(`/actions/${id}`, z.undefined(), { method: 'DELETE' }),
    onSuccess: changed,
  });
}

export function useTestAction(id: string) {
  const changed = useChanged();
  return useMutation({
    mutationFn: () => apiRequest(`/actions/${id}/test`, destinationTestSchema, { method: 'POST' }),
    onSuccess: changed,
  });
}
