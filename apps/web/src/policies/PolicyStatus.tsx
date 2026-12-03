import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { PolicyDate } from "./dates";
import { policyStateLabel, type Policy, type PolicyState } from "./transport";

const stateIcons: Record<PolicyState, IconName> = {
  draft: "copy", in_review: "search", changes_requested: "wrench", approved: "success",
  in_force: "checkDouble", superseded: "chevronsRight", retired: "stop",
};

export default function PolicyStatus({ state, revision }: { state: PolicyState; revision?: number }) {
  return (
    <HStack as="span" gap={1} vAlign="center">
      <Icon icon={stateIcons[state]} size="xsm" color="inherit" />
      <Text as="span" type="supporting">{policyStateLabel(state)}{revision === undefined ? "" : ` · revision ${revision}`}</Text>
    </HStack>
  );
}

export function PolicyNextReview({ policy }: { policy: Pick<Policy, "inForceRevision" | "reviewDue" | "nextReviewOn"> }) {
  if (policy.inForceRevision === null) return <Text as="span" type="supporting">No review date</Text>;
  if (policy.reviewDue) {
    return (
      <HStack as="span" gap={1} vAlign="center">
        <Icon icon="warning" size="xsm" color="inherit" />
        <Text as="span" type="supporting" hasTabularNumbers>Overdue · due <PolicyDate value={policy.nextReviewOn} missing="" /></Text>
      </HStack>
    );
  }
  return <Text as="span" type="supporting" hasTabularNumbers><PolicyDate value={policy.nextReviewOn} missing="No review date" /></Text>;
}
