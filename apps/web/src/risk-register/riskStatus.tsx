import { Text } from "@astryxdesign/core/Text";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { TightStack } from "../ui/layout";
import { lifecycleEntry, LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import { riskLevels, treatmentStrategies, type Risk } from "./transport";

/** Concise likelihood and impact pair for a table cell whose header names both. */
export function riskRatingPair(risk: Pick<Risk, "likelihood" | "impact">): string | null {
  if (!risk.likelihood && !risk.impact) return null;
  const likelihood = risk.likelihood ? riskLevels[risk.likelihood] : "Not assessed";
  const impact = risk.impact ? riskLevels[risk.impact] : "Not assessed";
  return `${likelihood} / ${impact}`;
}

/** Formats a likelihood × impact rating pair for record facts, or null when neither level is set. */
export function formatRatingPair(
  likelihood: Risk["likelihood"] | undefined,
  impact: Risk["impact"] | undefined,
): string | null {
  if (!likelihood && !impact) return null;
  const left = likelihood ? riskLevels[likelihood] : "Not assessed";
  const right = impact ? riskLevels[impact] : "Not assessed";
  return `${left} × ${right}`;
}

/** Concise rating phrase without embedded middle dots for single-fact slots. */
export function riskRatingCompact(risk: Pick<Risk, "likelihood" | "impact">): string | null {
  if (risk.likelihood && risk.impact) return `${riskLevels[risk.likelihood]} / ${riskLevels[risk.impact]}`;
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

/** Concise summary of acceptance state for peek navigation rows. */
export function riskAcceptanceSummary(risk: Risk): string | undefined {
  if (risk.treatment?.strategy !== "accept") return undefined;
  if (risk.acceptance) {
    const label = lifecycleEntry("risk_acceptance", risk.acceptance.state).label;
    return isSelfApprovedAcceptance(risk.acceptance) ? `${label} · ${NO_INDEPENDENT_APPROVER}` : label;
  }
  if (risk.ownerAcceptance) return "Accepted by owner";
  return "Needs acceptance";
}

/**
 * Concise, consistent status mark for a risk across the register, peek, and record Facts strip:
 * shows Closed when closed, the acceptance lifecycle (plus "No independent approver" whenever
 * self-approved, and concise owner sign-off distinction when awaiting or without governance approval)
 * when treated by Accept, and Active otherwise. Full approver/owner dates live on Acceptance and History.
 */
export function RiskStatusCell({ risk }: { risk: Risk }) {
  if (risk.closure) {
    return <LifecycleText kind="remediation" state="closed" />;
  }
  if (risk.treatment?.strategy === "accept") {
    const ownerAccepted = risk.ownerAcceptance ?? null;
    if (risk.acceptance) {
      const { state } = risk.acceptance;
      const singleOperator = isSelfApprovedAcceptance(risk.acceptance);
      const detail = ownerAccepted && state !== "approved" && state !== "review_due"
        ? "owner signed off"
        : undefined;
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
