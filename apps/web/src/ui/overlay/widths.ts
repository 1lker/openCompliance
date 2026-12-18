/**
 * The narrowest a `wide` form drawer gets where the screen is wider than the drawer's mobile breakpoint, in rem.
 * It is the width the stepped "Add starter controls" drawer had before the drawers were unified: half of a 768 px
 * screen (384 px) cuts the record picker's tabs short ("Che…"), and 40rem holds them.
 */
export const WIDE_DRAWER_MIN_WIDTH_REM = 40;

/**
 * The width of a `wide` info drawer or form drawer: half the window, never narrower than
 * `WIDE_DRAWER_MIN_WIDTH_REM` and never wider than the theme's `--oc-panel-wide-max` cap (set by the product owner, in
 * `appearance.tsx`).
 */
export const WIDE_DRAWER_WIDTH = `clamp(${WIDE_DRAWER_MIN_WIDTH_REM}rem, 50%, var(--oc-panel-wide-max))`;

/**
 * The width of a `wide` peek. A peek is read beside the list it was opened from, and the page gives it its width
 * (`usePeekReservesPage`), so it is narrower than a drawer: at 1280 px the list keeps about 480 px beside it.
 */
export const WIDE_PEEK_WIDTH = "30rem";

/** The width of a `page` form drawer: the whole window, for a form that is one long document (the policy editor). */
export const PAGE_DRAWER_WIDTH = "100dvw";
