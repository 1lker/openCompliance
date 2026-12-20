import { Text } from "@astryxdesign/core/Text";
import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import type { ReactNode } from "react";
import { useIsNarrow } from "./breakpoints";
import { formatCount } from "./format";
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

/** The shared muted group band with no disclosure. All setup choices stay in view. */
export function SetupGroupHeading({ label, count }: { label: string; count: number }) {
  return (
    <div className="oc-setup-group-heading">
      <Text as="h3" weight="medium">{label}</Text>
      <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(count)}</Text>
    </div>
  );
}

export function SelectionFooter({ label, names, actions }: { label: string; names: string; actions: ReactNode }) {
  return (
    <div className="oc-selection-footer">
      <div aria-live="polite">
        <Text type="label">{label}</Text>
        {names && <Text type="supporting" color="secondary">{names}</Text>}
      </div>
      {actions}
    </div>
  );
}

/** An ordered setup step keeps its name, status and action visible even while the status loads. */
export function SetupActionRow({ title, status, description, action }: {
  title: ReactNode;
  status?: ReactNode;
  description?: ReactNode;
  action: ReactNode;
}) {
  return (
    <div className="oc-setup-action-row">
      <div className="oc-setup-action-title">{title}</div>
      {status && <div className="oc-setup-action-status">{status}</div>}
      {description && <div className="oc-setup-action-description">{description}</div>}
      <div className="oc-setup-action-end">{action}</div>
    </div>
  );
}
