import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import "../icons";
import "../ui.css";

export type RemediationStatus = "open" | "verified";

/**
 * The state of a remediation task: open until its fix is verified, or until an operator closes it
 * by decision (`closedByDecision`). Neutral icon and text, never a pill.
 */
export function RemediationStatusText({ status, closedByDecision = false }: {
  status: RemediationStatus;
  closedByDecision?: boolean;
}) {
  const closed = status === "verified";
  return (
    <HStack gap={1.5} vAlign="center" className="oc-status-text">
      <Icon icon={closed ? "oc:taskClosed" : "oc:taskOpen"} size="sm" color="secondary" />
      <Text type="body">{closed ? (closedByDecision ? "Closed" : "Fixed") : "Open"}</Text>
    </HStack>
  );
}
