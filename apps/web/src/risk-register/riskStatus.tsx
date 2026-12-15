import { Text } from "@astryxdesign/core/Text";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import { impactScores, likelihoodScores, riskLevels, riskScoresOf, treatmentStrategies, type Risk } from "./transport";

/**
 * Formats one likelihood × impact assessment for record facts, naming each side and its score so "Likely (4) ×
 * Minor (2)" never leaves the reader guessing which is which, or null when neither side is scored.
 */
export function formatRatingPair(risk: Partial<Risk>, assessment: "inherent" | "residual" = "inherent"): string | null {
  const scores = riskScoresOf(risk);
  const likelihood = assessment === "inherent" ? scores.likelihood : scores.residualLikelihood;
  const impact = assessment === "inherent" ? scores.impact : scores.residualImpact;
  if (!likelihood && !impact) return null;
  const left = likelihood ? `${likelihoodScores[likelihood]} (${likelihood})` : "Likelihood not assessed";
  const right = impact ? `${impactScores[impact]} (${impact})` : "impact not assessed";
  return `${left} × ${right}`;
}

/** A frozen snapshot's rating, which records the low, medium or high levels only. */
export function formatLevelPair(
  likelihood: Risk["likelihood"] | undefined,
  impact: Risk["impact"] | undefined,
): string | null {
  if (!likelihood && !impact) return null;
  const left = likelihood ? `${riskLevels[likelihood]} likelihood` : "Likelihood not assessed";
  const right = impact ? `${riskLevels[impact]} impact` : "impact not assessed";
  return `${left} × ${right}`;
}

/** Concise rating phrase for single-fact slots, in the peek's `Likelihood × Impact` form. */
export function riskRatingCompact(risk: Pick<Risk, "likelihood" | "impact">): string | null {
  if (risk.likelihood && risk.impact) return `${riskLevels[risk.likelihood]} × ${riskLevels[risk.impact]}`;
  if (risk.likelihood) return `Likelihood ${riskLevels[risk.likelihood]}`;
  if (risk.impact) return `Impact ${riskLevels[risk.impact]}`;
  return null;
}

/** Concise summary of active treatment controls and items when no treatment strategy is selected yet. */
export function treatmentActivitySummary(
  risk: Pick<Risk, "treatmentControlCount" | "treatmentItemCounts">,
): string | null {
  const controls = risk.treatmentControlCount ?? 0;
  const items = risk.treatmentItemCounts?.total ?? 0;
  const parts: string[] = [];
  if (controls > 0) parts.push(`${controls} ${controls === 1 ? "control" : "controls"}`);
  if (items > 0) parts.push(`${items} ${items === 1 ? "item" : "items"}`);
  return parts.length > 0 ? parts.join(", ") : null;
}

/** Treatment strategy label, or active treatment activity summary when no strategy is recorded yet. */
export function riskTreatmentLabel(
  risk: Pick<Risk, "treatment" | "treatmentControlCount" | "treatmentItemCounts">,
): string | null {
  if (risk.treatment) return treatmentStrategies[risk.treatment.strategy];
  return treatmentActivitySummary(risk);
}

/**
 * Displays a risk's treatment state without contradicting linked treatment controls or plan items:
 * shows the chosen strategy when set, active control/item counts with "Strategy not set" when
 * controls or plan items exist without a strategy, and "Not set" otherwise.
 */
export function RiskTreatmentCell({
  risk,
}: {
  risk: Pick<Risk, "treatment" | "treatmentControlCount" | "treatmentItemCounts">;
}) {
  if (risk.treatment) {
    return <Text>{treatmentStrategies[risk.treatment.strategy]}</Text>;
  }
  const activity = treatmentActivitySummary(risk);
  if (activity) {
    return (
      <TightStack>
        <Text>{activity}</Text>
        <Text type="supporting" color="secondary">Strategy not set</Text>
      </TightStack>
    );
  }
  return <Text color="secondary">Not set</Text>;
}

/** Whether a risk's active or review-due acceptance was approved without an independent approver. */
export function isSelfApprovedAcceptance(acceptance: Risk["acceptance"]): boolean {
  return Boolean(
    acceptance
    && (acceptance.state === "approved" || acceptance.state === "review_due")
    && acceptance.decision?.singleOperator === true,
  );
}

/**
 * Concise, consistent status mark for a risk across the register, peek, and record Facts strip:
 * shows Closed when closed, Draft while a risk added from the common risks is not reassessed yet, the acceptance lifecycle (plus "No independent approver" whenever
 * self-approved, and concise owner sign-off distinction when awaiting or without governance approval)
 * when treated by Accept, and Active otherwise. Full approver/owner dates live on Acceptance and History.
 * `isOneLine` (a register row's end slot) puts "No independent approver" beside the state instead of under it.
 */
export function RiskStatusCell({ risk, isOneLine = false }: { risk: Risk; isOneLine?: boolean }) {
  if (risk.closure) {
    return <LifecycleText kind="remediation" state="closed" />;
  }
  if (risk.draft) {
    return <LifecycleText kind="record" state="draft" />;
  }
  if (risk.treatment?.strategy === "accept") {
    const ownerAccepted = risk.ownerAcceptance ?? null;
    if (risk.acceptance) {
      const { state } = risk.acceptance;
      const singleOperator = isSelfApprovedAcceptance(risk.acceptance);
      const detail = ownerAccepted && state !== "approved" && state !== "review_due"
        ? "owner signed off"
        : undefined;
      if (singleOperator && isOneLine) {
        return <LifecycleText kind="risk_acceptance" state={state} detail={NO_INDEPENDENT_APPROVER} />;
      }
      if (singleOperator) {
        return (
          <TightStack>
            <LifecycleText kind="risk_acceptance" state={state} />
            <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>
          </TightStack>
        );
      }
      return <LifecycleText kind="risk_acceptance" state={state} detail={detail} />;
    }
    if (ownerAccepted) {
      return <LifecycleText kind="risk_acceptance" state="approved" detail="owner sign-off" />;
    }
    return <StatusMark form="attention" label="Needs acceptance" />;
  }
  return <LifecycleText kind="record" state="active" />;
}
