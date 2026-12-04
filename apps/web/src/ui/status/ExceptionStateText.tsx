import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { DueText } from "./DueText";
import { LifecycleText } from "./LifecycleText";
import "../icons";
import "../ui.css";

export type ExceptionState = "pending" | "approved" | "rejected" | "expired";

/**
 * The state of a check exception: waiting for a decision since it was proposed, approved,
 * rejected, or expired on its expiry date. Neutral icon and text, never a pill.
 */
export function ExceptionStateText({ state, proposedAt, expiresAt }: {
  state: ExceptionState;
  proposedAt?: string;
  expiresAt: string;
}) {
  switch (state) {
    case "approved":
      return <LifecycleText state="approved" />;
    case "expired":
      return <DueText date={expiresAt} state="expired" />;
    case "pending":
      return proposedAt ? <DueText date={proposedAt} state="waiting" /> : (
        <HStack gap={1.5} vAlign="center" className="oc-status-text">
          <Icon icon="clock" size="sm" color="secondary" />
          <Text type="body">Waiting for a decision</Text>
        </HStack>
      );
    case "rejected":
      return (
        <HStack gap={1.5} vAlign="center" className="oc-status-text">
          <Icon icon="oc:exceptionRejected" size="sm" color="secondary" />
          <Text type="body">Rejected</Text>
        </HStack>
      );
  }
}
