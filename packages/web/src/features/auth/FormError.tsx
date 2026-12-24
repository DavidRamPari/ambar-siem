import { CircleAlert } from 'lucide-react';
import type { ReactNode } from 'react';

/** Under a form: what has to be put right, read out as soon as it appears. */
export function FormError({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="flex items-start gap-2 font-semibold text-danger">
      <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
      <span>{children}</span>
    </p>
  );
}
