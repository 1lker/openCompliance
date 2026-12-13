import { Text } from "@astryxdesign/core/Text";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import type { Policy, PolicyState } from "./transport";

/** The policy's state, then its revision as plain text beside the mark: `Approved · Revision 1`. */
export default function PolicyStatus({ state, revision, size }: { state: PolicyState; revision?: number; size?: StatusTextSize }) {
  return <LifecycleText kind="policy" state={state} detail={revision === undefined ? undefined : `Revision ${revision}`} size={size} />;
}

export function PolicyNextReview({ policy, prefix, size }: {
  policy: Pick<Policy, "inForceRevision" | "reviewDue" | "nextReviewOn">;
  prefix?: string;
  size?: StatusTextSize;
}) {
  const date = policy.inForceRevision === null ? null : policy.nextReviewOn;
  return <DueText date={date} state={policy.reviewDue ? "overdue" : "none"} prefix={prefix} noDateText="No review date" size={size} />;
}

/** Which revision is in force, when the policy's state does not already say it. */
export function InForceNote({ policy }: { policy: { state: PolicyState; inForceRevision: number | null } }) {
  if (policy.state === "in_force") return null;
  return (
    <Text as="span" type="supporting" color="secondary">
      {policy.inForceRevision === null ? "Nothing in force" : `Revision ${policy.inForceRevision} in force`}
    </Text>
  );
}

/** Acknowledgements of the revision in force: "3 of 5 acknowledged", or that nobody is asked to acknowledge it. */
export function acknowledgementText({ acknowledged, assigned }: { acknowledged: number; assigned: number }): string {
  return assigned === 0 ? "No acknowledgements assigned" : `${acknowledged} of ${assigned} acknowledged`;
}
