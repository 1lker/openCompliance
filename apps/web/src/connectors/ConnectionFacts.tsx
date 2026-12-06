import { useMediaQuery } from "@astryxdesign/core/hooks";
import { MetadataList } from "@astryxdesign/core/MetadataList";
import type { ReactNode } from "react";

/** Below 640 px (DESIGN.md 4.8) a connection page's facts stack. */
const STACKED_QUERY = "(width < 40rem)";

/**
 * The facts strip of a connection page (DESIGN.md pattern 18): one row of `MetadataListItem`s, which stacks one fact
 * per row, in the same order, on a narrow screen.
 */
export function ConnectionFacts({ children }: { children: ReactNode }) {
  const stacked = useMediaQuery(STACKED_QUERY);
  return stacked
    ? <MetadataList label={{ position: "top" }}>{children}</MetadataList>
    : <MetadataList orientation="horizontal">{children}</MetadataList>;
}
