import { useTranslation } from "react-i18next";
import type { PolicyDistributionOverview } from "../policy-acknowledgements/transport";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/Person";
import { SegmentedBar } from "../ui/SegmentedBar";
import { policyOpening, type PolicyAcknowledgements } from "./openingSentence";
import type { PolicyDetail } from "./transport";

/** A bar with one part only repeats the sentence above it. */
const BAR_PARTS_MIN = 2;

/**
 * Who acknowledged the revision in force, counted as the Policies list counts it: from the open round of that revision.
 * Assignments made before rounds existed carry no revision here, so their count is left to the Acknowledgements tab.
 */
export function inForceAcknowledgements(
  inForceRevision: number | null,
  read: { data?: PolicyDistributionOverview; status: "loading" | "ready" | "error" | "unavailable" },
): PolicyAcknowledgements {
  if (inForceRevision === null || read.status === "unavailable") return { status: "hidden" };
  if (!read.data) return { status: read.status === "error" ? "failed" : "loading" };
  const { latestOpenRoundId, latestOpenCounts, legacyAssignmentsCount, rounds } = read.data;
  const open = rounds.find((round) => round.id === latestOpenRoundId);
  if (open && latestOpenCounts && open.revision === inForceRevision) return { status: "ready", counts: latestOpenCounts };
  if (latestOpenRoundId || legacyAssignmentsCount > 0) return { status: "hidden" };
  return { status: "ready", counts: { acknowledged: 0, overdue: 0, pending: 0, requiredTotal: 0 } };
}

/** A policy retired before its date came was never in force, so that step is left out. */
function wasInForce(effectiveFrom: string, retiredAt: string | null) {
  return retiredAt === null || effectiveFrom <= retiredAt.slice(0, "YYYY-MM-DD".length);
}

/** Whether a policy applies and who has read it, then how it got there and when it is due again, first on its record page. */
export function PolicyOutcome({ detail, acknowledgements, onOpenHistory }: {
  detail: PolicyDetail;
  acknowledgements: PolicyAcknowledgements;
  onOpenHistory: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const { policy, currentRevision, inForceRevision } = detail;
  const { strong, calm } = policyOpening(detail, acknowledgements);
  const isRetired = policy.retiredAt !== null;
  const counts = acknowledgements.status === "ready" && !isRetired ? acknowledgements.counts : null;
  const segments = counts ? [
    { label: t("policies.opening.overdue"), count: counts.overdue, variant: "error" as const },
    { label: t("policies.opening.pending"), count: counts.pending, variant: "info" as const },
    { label: t("policies.opening.acknowledged"), count: counts.acknowledged, variant: "success" as const },
  ].filter((segment) => segment.count > 0) : [];
  const { submission, review, publication } = inForceRevision ?? currentRevision;
  const target = { onSelect: onOpenHistory };
  const steps: OutcomeStep[] = [
    ...(submission ? [{
      key: "submitted", label: t("policies.submitted"), state: "done" as const, date: submission.submittedAt, target,
      note: submission.submittedBy ? personName(submission.submittedBy) : undefined,
    }] : []),
    ...(review?.decision === "approved" ? [{
      key: "approved", label: t("policies.approved"), state: "done" as const, date: review.reviewedAt, target,
      note: review.reviewedBy ? personName(review.reviewedBy) : undefined,
    }] : []),
    ...(publication && wasInForce(publication.effectiveFrom, policy.retiredAt) ? [{
      key: "in-force", label: t("policies.inForce"), state: inForceRevision || isRetired ? "done" as const : "todo" as const,
      date: publication.effectiveFrom, target,
    }] : []),
    ...(isRetired ? [{
      key: "retired", label: t("policies.retired"), state: "done" as const, date: policy.retiredAt, target,
    }] : inForceRevision && policy.nextReviewOn ? [{
      key: "review", label: t("policies.nextReview"), state: policy.reviewDue ? "late" as const : "todo" as const,
      date: policy.nextReviewOn, note: policy.reviewDue ? t("policies.opening.late") : undefined,
    }] : []),
  ];
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      {counts && segments.length >= BAR_PARTS_MIN && (
        <SegmentedBar isLead tone="solid" total={counts.requiredTotal} segments={segments} />
      )}
      {steps.length > 0 && <OutcomeSteps label={t("policies.opening.steps")} steps={steps} />}
    </OutcomePanel>
  );
}
