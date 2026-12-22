/**
 * A window of a given width. jsdom has no `matchMedia`, and without it the app draws its
 * desktop layout with no side panel; these make the one media query of each layout true.
 */
import { PHONE_QUERY, WIDE_QUERY } from '../src/lib/media';

function windowMatching(match: string): () => void {
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    value: (query: string) => ({
      matches: query === match,
      media: query,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    }),
  });
  // Deleting it gives back jsdom's window, which has none of its own.
  return () => Reflect.deleteProperty(window, 'matchMedia');
}

/** A phone: tables are cards and the matrix is a list. Returns what puts the window back. */
export const phoneWindow = () => windowMatching(PHONE_QUERY);

/** A window wide enough for the alerts' side panel. */
export const wideWindow = () => windowMatching(WIDE_QUERY);
