import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { OcIconName } from "../icons";
import "../icons";
import "../ui.css";

export type Lifecycle =
  | "draft"
  | "proposed"
  | "in_review"
  | "approved"
  | "in_force"
  | "in_use"
  | "superseded"
  | "active"
  | "ended"
  | "revoked"
  | "retired"
  | "withdrawn"
  | "dismissed";

/** Lifecycle states are facts about a record, not outcomes: neutral, one icon each, no pill. */
export const LIFECYCLE_FORMS: Record<Lifecycle, { label: string; icon: OcIconName }> = {
  draft: { label: "Draft", icon: "oc:draft" },
  proposed: { label: "Proposed", icon: "oc:proposed" },
  in_review: { label: "In review", icon: "oc:inReview" },
  approved: { label: "Approved", icon: "oc:approved" },
  in_force: { label: "In force", icon: "oc:inForce" },
  in_use: { label: "In use", icon: "oc:inUse" },
  superseded: { label: "Superseded", icon: "oc:superseded" },
  active: { label: "Active", icon: "oc:active" },
  ended: { label: "Ended", icon: "oc:ended" },
  revoked: { label: "Revoked", icon: "oc:revoked" },
  retired: { label: "Retired", icon: "oc:retired" },
  withdrawn: { label: "Withdrawn", icon: "oc:withdrawn" },
  dismissed: { label: "Dismissed", icon: "oc:dismissed" },
};

export function LifecycleText({ state }: { state: Lifecycle }) {
  const form = LIFECYCLE_FORMS[state];
  return (
    <HStack gap={1.5} vAlign="center" className="oc-status-text">
      <Icon icon={form.icon} size="sm" color="secondary" />
      <Text type="body">{form.label}</Text>
    </HStack>
  );
}
