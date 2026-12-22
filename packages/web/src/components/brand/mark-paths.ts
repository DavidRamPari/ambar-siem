/**
 * Geometry of the Ámbar mark (docs/decisions/S49.md): a tower that keeps watch and, behind
 * it, its light.
 *
 * `TOWER` is the drawing for every size from 24 px up, in modules: the tower is 17 wide and
 * 22 tall, centred on x = 0 with its top at y = 0 (three merlons 3 wide with gaps of 2, a band,
 * a body that narrows upwards, a collar and a base). The light is the part of a disc (centre
 * 8, 11.5, radius 4) that shows to the right of the body with a gap of one module, which is
 * why it reads as a half disc and why the mark still works in one colour.
 *
 * `TOWER_SMALL` is the same drawing redrawn for 16 px on a 16-unit grid, with whole pixels for
 * the merlons and their gaps, so the favicon stays sharp on a screen at 100 % (S7b drew its
 * mark on a 16-unit grid for the same reason).
 */
export const TOWER = {
  ink: 'M-6.5 0H-3.5V3H-1.5V0H1.5V3H3.5V0H6.5V6H4.5L5.5 17H7V19H8.5V22H-8.5V19H-7V17H-5.5L-4.5 6H-6.5Z',
  light: 'M5.706 8.223A4 4 0 1 1 6.335 15.137Z',
  /** Centre of the light's disc. */
  lightAt: [8, 11.5],
  /** Tower and light together: x, y, width, height. */
  box: [-8.5, 0, 20.5, 22],
} as const;

/** The 16 px drawing; its box is the whole 16 by 16 square. */
export const TOWER_SMALL = {
  ink: 'M3 2H5V4H6V2H8V4H9V2H11V6H9.5L10 11H11V12H12V14H2V12H3V11H4L4.5 6H3Z',
  light: 'M10.525 6.198A2.5 2.5 0 1 1 11 10.949Z',
} as const;
