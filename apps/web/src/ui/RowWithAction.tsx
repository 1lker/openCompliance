import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useIsNarrow } from "./breakpoints";
import { Actions } from "./layout/Actions";

/**
 * A list row with one trailing action (LAYOUT-SPEC §3).
 * Uses `useIsNarrow()` (640 px) instead of CSS media queries: from 640 px the action sits at the row end
 * inside `Actions`; below 640 px it stacks under the summary.
 */
export function RowWithAction({ summary, action }: { summary: ReactNode; action?: ReactNode }) {
  const narrow = useIsNarrow();
  if (narrow) {
    return (
      <VStack gap={2}>
        {summary}
        {action && <Actions stretchBelow="narrow">{action}</Actions>}
      </VStack>
    );
  }
  return (
    <HStack gap={3} justify="between" vAlign="center">
      <StackItem size="fill">{summary}</StackItem>
      {action && <Actions align="end">{action}</Actions>}
    </HStack>
  );
}
