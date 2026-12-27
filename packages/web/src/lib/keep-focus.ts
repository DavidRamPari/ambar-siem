import { useEffect } from 'react';

/** The parts of a page that a screen reader names, and what is around everything else. */
const PLACES = [
  '[role="dialog"]',
  'section[aria-labelledby]',
  'section[aria-label]',
  'ul[aria-label]',
  'ol[aria-label]',
  'fieldset',
  'form',
  'table',
  'nav',
  'aside',
  'main',
].join(',');

/** From the nearest to the farthest. */
function placesAround(element: Element): Element[] {
  const places: Element[] = [];
  let place = element.parentElement?.closest(PLACES);
  while (place) {
    places.push(place);
    place = place.parentElement?.closest(PLACES);
  }
  return places;
}

function focusPlace(place: Element): boolean {
  if (!(place instanceof HTMLElement)) return false;
  if (!place.hasAttribute('tabindex')) {
    // Only while it has the focus: a panel is no stop of the Tab key, nor of a click.
    place.tabIndex = -1;
    place.addEventListener('blur', () => place.removeAttribute('tabindex'), { once: true });
  }
  place.focus({ preventScroll: true });
  return document.activeElement === place;
}

/**
 * What has the focus can leave the page. The button that acknowledges an alert is gone once it
 * is acknowledged, and a value is once it is left out of a search. The browser gives the focus
 * to nobody then: a screen reader starts again from the top of the page, and a drawer does not
 * hear Escape. So the focus goes to the nearest place around it that is still there (S71).
 *
 * Whoever knows better where it has to go says so, as always, by moving it: this only acts when
 * nothing has it.
 */
export function useKeepFocus(): void {
  useEffect(() => {
    let had: Element | null = null;
    let places: Element[] = [];

    function onFocusIn({ target }: FocusEvent): void {
      had = target instanceof Element ? target : null;
      places = had ? placesAround(had) : [];
    }
    const observer = new MutationObserver(() => {
      if (had === null || had.isConnected) return;
      had = null;
      if (document.activeElement !== document.body) return;
      places.some((place) => place.isConnected && focusPlace(place));
    });

    document.addEventListener('focusin', onFocusIn);
    observer.observe(document.body, { childList: true, subtree: true });
    return () => {
      document.removeEventListener('focusin', onFocusIn);
      observer.disconnect();
    };
  }, []);
}
