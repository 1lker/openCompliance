import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { Region } from "../ui/Region";

/** The `width` a button in a region takes: the whole row below 640 px, its own width from there up. */
export type ActionWidth = "100%" | undefined;

/**
 * A `Region` whose actions follow DESIGN.md 4.8. From 640 px the buttons sit at the end of the heading row; below it
 * they stack at full width under the heading. The `menu` is an icon button and stays at the end of the heading row at
 * every width.
 */
export function ActionRegion({ title, description, actions, menu, children }: {
  title: string;
  description?: ReactNode;
  /** The region's secondary buttons, given the width each one takes. */
  actions?: (width: ActionWidth) => ReactNode;
  menu?: ReactNode;
  children?: ReactNode;
}) {
  const narrow = useIsNarrow();
  const buttons = actions?.(narrow ? "100%" : undefined);
  const inRow = narrow ? menu : <>{buttons}{menu}</>;
  return (
    <Region title={title} description={description} actions={buttons || menu ? inRow : undefined}>
      {narrow && buttons && <VStack gap={2}>{buttons}</VStack>}
      {children}
    </Region>
  );
}
