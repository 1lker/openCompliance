import { Text } from "@astryxdesign/core/Text";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { Policy, PolicyState } from "./transport";

/** The policy's state, then its revision as plain text beside the mark: `Approved · Revision 1`. */
export default function PolicyStatus({ state, revision }: { state: PolicyState; revision?: number }) {
  return <LifecycleText kind="policy" state={state} detail={revision === undefined ? undefined : `Revision ${revision}`} />;
}

export function PolicyNextReview({ policy }: { policy: Pick<Policy, "inForceRevision" | "reviewDue" | "nextReviewOn"> }) {
  if (policy.inForceRevision === null) return <Text as="span" type="supporting">No review date</Text>;
  return <DueText date={policy.nextReviewOn} state={policy.reviewDue ? "overdue" : "none"} noDateText="No review date" />;
}
