import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Text } from "@astryxdesign/core/Text";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import type { Policy, PolicyState } from "./transport";

/** The policy's state, then its revision as plain text beside the mark: `Approved · Revision 1`. */
export default function PolicyStatus({ state, revision, size }: { state: PolicyState; revision?: number; size?: StatusTextSize }) {
  const { t } = useTranslation("policies-risks-checks");
  return <LifecycleText kind="policy" state={state} detail={revision === undefined ? undefined : t("policies.numberedRevision", { value: formatInlineCount(revision) })} size={size} />;
}

export function PolicyNextReview({ policy, prefix, size }: {
  policy: Pick<Policy, "inForceRevision" | "reviewDue" | "nextReviewOn">;
  prefix?: string;
  size?: StatusTextSize;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const date = policy.inForceRevision === null ? null : policy.nextReviewOn;
  return <DueText date={date} state={policy.reviewDue ? "overdue" : "none"} prefix={prefix} noDateText={t("policies.noReviewDate")} size={size} />;
}

/** Which revision is in force, when the policy's state does not already say it. */
export function InForceNote({ policy }: { policy: { state: PolicyState; inForceRevision: number | null } }) {
  const { t } = useTranslation("policies-risks-checks");
  if (policy.state === "in_force") return null;
  return (
    <Text as="span" type="supporting" color="secondary">
      {policy.inForceRevision === null ? t("policies.nothingInForce") : t("policies.inForceRevision", { value: formatInlineCount(policy.inForceRevision) })}
    </Text>
  );
}

/** Acknowledgements of the revision in force: "3 of 5 acknowledged", or that nobody is asked to acknowledge it. */
export function acknowledgementText({ acknowledged, assigned }: { acknowledged: number; assigned: number }): string {
  return assigned === 0 ? translate("policies.noAcknowledgementsAssigned") : translate("policies.acknowledgedRatio", { acknowledged: formatInlineCount(acknowledged), assigned: formatInlineCount(assigned) });
}

type RevisionState = Pick<Policy, "currentRevision" | "inForceRevision" | "currentState">;

/**
 * The revision number shown beside the state when it tells something: not when it is the in-force revision named in
 * the meta line, and not while the policy has only its first revision.
 */
export function stateRevision(policy: RevisionState): number | undefined {
  if (policy.currentRevision === 1) return undefined;
  return policy.currentState === "in_force" && policy.inForceRevision === policy.currentRevision
    ? undefined
    : policy.currentRevision;
}

/** Which revision is in force, beside the owner: said only when the policy has had more than one revision. */
export function inForceText(policy: RevisionState) {
  // Nothing in force is what the row's Draft, In review or Approved chip already says.
  if (policy.inForceRevision === null) return undefined;
  if (policy.inForceRevision === 1 && policy.currentRevision === 1) return undefined;
  return policy.currentState === "in_force"
    ? translate("policies.numberedRevision", { value: formatInlineCount(policy.inForceRevision) })
    : translate("policies.inForceRevision", { value: formatInlineCount(policy.inForceRevision) });
}
