/** Why the server did not take a destination (S34), when its form can say it. */
import { DESTINATION_CONFLICTS } from '@centinela/shared';
import type { TFunction } from 'i18next';
import { reasonOf } from '../auth/reasons';

/** Undefined for any other error, which is shown as everywhere else. */
export function conflictText(t: TFunction, error: unknown): string | undefined {
  const reason = reasonOf(error);
  const conflict = DESTINATION_CONFLICTS.find((known) => known === reason);
  return conflict && t(`notifications.conflicts.${conflict}`);
}
