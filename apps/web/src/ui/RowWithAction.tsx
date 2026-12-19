import { CompactActions } from "./CompactActions";
import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import type { ReactNode } from "react";
import { useIsNarrow } from "./breakpoints";
import { Actions } from "./layout/Actions";
import "./ui.css";

/** A summary with its action at the end of the first line on phones. */
export function RowWithAction({ summary, action }: { summary: ReactNode; action?: ReactNode }) {
  const narrow = useIsNarrow();
  if (narrow) {
    return (
      <div className="oc-row-with-action-narrow">
        <div className="oc-row-with-action-summary">{summary}</div>
        {action && (
          <div className="oc-row-with-action-end">
            <Actions align="end"><CompactActions row>{action}</CompactActions></Actions>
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
