/** What somebody writes of an action (S36), and what of it is sent. */
import {
  ACTION_APPROVERS,
  ENTITY_KINDS,
  webhookAddressSchema,
  type Action,
  type ActionApprovers,
  type ActionCreateBody,
  type ActionUpdateBody,
  type EntityKind,
} from '@centinela/shared';

export interface ActionDraft {
  name: string;
  description: string;
  target: EntityKind;
  approvers: ActionApprovers;
  url: string;
}
export type ActionField = 'name' | 'url';

export const emptyAction = (): ActionDraft => ({
  name: '',
  description: '',
  target: 'address',
  approvers: 'other',
  url: '',
});

export const actionDraftOf = ({ name, description, target, approvers }: Action): ActionDraft => ({
  name,
  description,
  target,
  approvers,
  url: '',
});

export const targetOf = (value: string): EntityKind =>
  ENTITY_KINDS.find((kind) => kind === value) ?? 'address';
export const approversOf = (value: string): ActionApprovers =>
  ACTION_APPROVERS.find((who) => who === value) ?? 'other';

type Read<T> = { body: T; invalid?: undefined } | { body?: undefined; invalid: ActionField };

/** The body of a new action, or the first thing that is missing. */
export function newActionOf(draft: ActionDraft): Read<ActionCreateBody> {
  const { url, ...rest } = draft;
  if (draft.name.trim() === '') return { invalid: 'name' };
  if (!webhookAddressSchema.safeParse(url).success) return { invalid: 'url' };
  return { body: { ...rest, credentials: { url: url.trim() } } };
}

/** What changes of one that there is. Its address, only when somebody writes another. */
export function changesOfAction(draft: ActionDraft): Read<ActionUpdateBody> {
  const { url, ...rest } = draft;
  if (draft.name.trim() === '') return { invalid: 'name' };
  if (url.trim() === '') return { body: rest };
  if (!webhookAddressSchema.safeParse(url).success) return { invalid: 'url' };
  return { body: { ...rest, credentials: { url: url.trim() } } };
}
