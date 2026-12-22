/**
 * Media queries from React. Without `matchMedia` (jsdom in tests, very old browsers) every
 * query is false, so the desktop layout is the fallback.
 */
import { useSyncExternalStore } from 'react';

function matches(query: string): boolean {
  return typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia(query).matches
    : false;
}

export function useMediaQuery(query: string): boolean {
  return useSyncExternalStore(
    (listener) => {
      if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
        return () => undefined;
      }
      const list = window.matchMedia(query);
      list.addEventListener('change', listener);
      return () => list.removeEventListener('change', listener);
    },
    () => matches(query),
    () => false,
  );
}

/** A phone: below Tailwind's `sm` (640 px), where tables become cards (DESIGN.md §5). */
export const PHONE_QUERY = '(max-width: 639.98px)';

export function usePhone(): boolean {
  return useMediaQuery(PHONE_QUERY);
}

/** Wide enough for the alerts' side panel (S50-01); narrower windows open the alert's page. */
export const WIDE_QUERY = '(min-width: 1024px)';
