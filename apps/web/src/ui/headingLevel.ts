import { createContext } from "react";

/**
 * The heading level of an empty state's title where it stands: 2 directly under a page's title, 3 inside a titled
 * region, a side panel, a form or a dialog, 4 inside a region that is itself inside a region. `Page`, `Region` and the
 * overlays set it, so no level is skipped.
 */
export const EmptyStateHeadingLevel = createContext<2 | 3 | 4>(3);
