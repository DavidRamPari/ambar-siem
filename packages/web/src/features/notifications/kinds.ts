/** The kinds of destination (S34): the picture of each one, and who is behind it. */
import type { Destination, DestinationKind } from '@centinela/shared';
import { Hash, Mail, MessagesSquare, Send, Webhook, type LucideIcon } from 'lucide-react';

export const KIND_ICONS: Readonly<Record<DestinationKind, LucideIcon>> = {
  email: Mail,
  slack: Hash,
  teams: MessagesSquare,
  telegram: Send,
  webhook: Webhook,
};

/** Who gets it, when it can be said: the address of a channel is a secret. */
export function whereOf(destination: Destination): string | null {
  switch (destination.kind) {
    case 'email':
      return destination.settings.to.join(', ');
    case 'telegram':
      return destination.settings.chatId;
    case 'webhook':
      return destination.host;
    default:
      return null;
  }
}
