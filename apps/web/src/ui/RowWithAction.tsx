import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import type { ReactNode } from "react";
import { useIsNarrow } from "./breakpoints";
import { Actions } from "./layout/Actions";
import "./ui.css";

/**
 * A list row with one trailing action (LAYOUT-SPEC §3).
 * Uses `useIsNarrow()` (640 px) instead of CSS media queries: from 640 px the action sits at the row end
 * inside `Actions`; below 640 px it stacks under the summary unless it is a compact overflow menu.
 */
export function RowWithAction({ summary, action }: { summary: ReactNode; action?: ReactNode }) {
  const narrow = useIsNarrow();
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
