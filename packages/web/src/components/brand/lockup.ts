/**
 * Where the tower and the word sit in the lockup (docs/decisions/S49.md), in letter units
 * (the 7-unit Corridor box, baseline at 7). The tower is exactly as tall as the word with its
 * accent: its top is level with the tip of the accent and its base stands on the baseline.
 * Shared by the `Lockup` component and the brand files, so the two cannot drift apart.
 */
import { LETTERS, WORDMARK, layout, topOf } from './corridor';
import { TOWER } from './mark-paths';

/** Space between the light and the first letter. */
export const LOCKUP_GAP = 2;

export interface LockupGeometry {
  /** Top of the drawing: the tip of the accent (negative, above the ascender). */
  top: number;
  /** From the top to the baseline. */
  height: number;
  /** Tower modules to letter units. */
  towerScale: number;
  /** Translation that puts the tower's box at x = 0 and its base on the baseline. */
  towerX: number;
  towerY: number;
  /** Where the word starts. */
  wordX: number;
  /** Total width. */
  width: number;
}

export function lockupGeometry(word: string = WORDMARK): LockupGeometry {
  const top = topOf(word, LETTERS);
  const height = 7 - top;
  const [boxX, boxY, boxWidth, boxHeight] = TOWER.box;
  const towerScale = height / boxHeight;
  const wordX = boxWidth * towerScale + LOCKUP_GAP;
  return {
    top,
    height,
    towerScale,
    towerX: -boxX * towerScale,
    towerY: top - boxY * towerScale,
    wordX,
    width: wordX + layout(word, LETTERS).width,
  };
}
