import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { Region } from "./Region";

/**
 * A `Region` whose actions follow DESIGN.md 4.8. From 640 px the buttons sit at the end of the heading row; below it
 * they stack under the heading and fill its width. The `menu` is an icon button and stays at the end of the heading
 * row at every width.
 */
export function ActionRegion({ title, meta, description, actions, menu, children }: {
  title: string;
  /** The region's one line of supporting text beside the title. */
  meta?: ReactNode;
  description?: ReactNode;
  /** The region's secondary buttons. */
  actions?: ReactNode;
  menu?: ReactNode;
  children?: ReactNode;
}) {
  const narrow = useIsNarrow();
  const inRow = narrow ? menu : <>{actions}{menu}</>;
  // A row that holds only the menu lets a long title wrap inside its own space, so the menu never drops under it.
  const menuOnly = Boolean(menu) && (narrow || !actions);
  return (
    <Region title={title} meta={meta} description={description} actions={actions || menu ? inRow : undefined}
      className={menuOnly ? "oc-region-menu-only" : undefined}>
      {narrow && actions && <VStack gap={2}>{actions}</VStack>}
      {children}
    </Region>
  );
}
