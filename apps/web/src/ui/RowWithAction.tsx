import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import type { ReactNode } from "react";
import { useIsNarrow } from "./breakpoints";
import { Actions } from "./layout/Actions";
import "./ui.css";

/**
 * A list row with one trailing action (LAYOUT-SPEC §3).
 * Uses `useIsNarrow()` (640 px) instead of CSS media queries: from 640 px the action sits at the row end
 * inside `Actions`; below 640 px it stacks under the summary unless it is a compact overflow menu. With `isOnFirstLine` a small
 * action (a `⋯`, `Undo`) stands at the end of the summary's first line at every width and adds no height to it.
 */
export function RowWithAction({ summary, action, isOnFirstLine = false }: { summary: ReactNode; action?: ReactNode; isOnFirstLine?: boolean }) {
  const narrow = useIsNarrow();
  if (isOnFirstLine) {
    return (
      <div className="oc-row-with-action-line">
        <div>{summary}</div>
        <div className="oc-row-with-action-line-end">{action}</div>
      </div>
    );
  }
  if (narrow) {
    return (
      <div className="oc-row-with-action-narrow">
        <div className="oc-row-with-action-summary">{summary}</div>
        {action && (
          <div className="oc-row-with-action-end">
            <Actions stretchBelow="narrow">{action}</Actions>
          </div>
        )}
      </div>
    );
  }
  return (
    <HStack gap={3} justify="between" vAlign="center">
      <StackItem size="fill">{summary}</StackItem>
      {action && (
        <StackItem size="static">
          <Actions align="end">{action}</Actions>
        </StackItem>
      )}
    </HStack>
  );
}
