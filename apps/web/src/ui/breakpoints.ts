import { useMediaQuery } from "@astryxdesign/core/hooks";

/**
 * DESIGN.md 4.8 and LAYOUT-SPEC §6: the two breakpoints Astryx itself uses.
 * - Below 640 px (`40rem`): stacked register rows, full-width drawers/peeks, stacked header actions.
 * - Below 1024 px (`64rem`): side rail collapses to mobile drawer, split view stacks.
 */
export const NARROW_BREAKPOINT_PX = 640;
export const COMPACT_BREAKPOINT_PX = 1024;

export const NARROW_MEDIA_QUERY = "(width < 40rem)";
export const COMPACT_MEDIA_QUERY = "(width < 64rem)";

export { useMediaQuery };

/** True below 640 px (`40rem`), where register rows and page header actions stack. */
export function useIsNarrow(): boolean {
  return useMediaQuery(NARROW_MEDIA_QUERY);
}

/** True below 1024 px (`64rem`), where the side rail collapses to the mobile drawer and splits stack. */
export function useIsCompact(): boolean {
  return useMediaQuery(COMPACT_MEDIA_QUERY);
}
