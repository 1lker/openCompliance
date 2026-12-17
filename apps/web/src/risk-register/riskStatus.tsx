import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Text } from "@astryxdesign/core/Text";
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
  const left = likelihood
    ? translate("risks.scored", { label: likelihoodScores[likelihood], score: formatInlineCount(likelihood) })
    : translate("risks.noLikelihood");
  const right = impact
    ? translate("risks.scored", { label: impactScores[impact], score: formatInlineCount(impact) })
    : translate("risks.noImpact");
  return translate("risks.ratingPair", { likelihood: left, impact: right });
}

/** A frozen snapshot's rating, which records the low, medium or high levels only. */
export function formatLevelPair(
  likelihood: Risk["likelihood"] | undefined,
  impact: Risk["impact"] | undefined,
): string | null {
  if (!likelihood && !impact) return null;
  const left = likelihood
    ? translate("risks.levelLikelihood", { level: riskLevels[likelihood] })
    : translate("risks.noLikelihood");
  const right = impact
    ? translate("risks.levelImpact", { level: riskLevels[impact] })
    : translate("risks.noImpact");
  return translate("risks.ratingPair", { likelihood: left, impact: right });
}

/** Concise rating phrase for single-fact slots: the likelihood and impact scores, `3 × 4`, as the matrix reads them. */
export function riskRatingCompact(risk: Partial<Risk>): string | null {
  const { likelihood, impact } = riskScoresOf(risk);
  if (likelihood && impact) {
    return translate("risks.ratingPair", { likelihood: formatInlineCount(likelihood), impact: formatInlineCount(impact) });
  }
  if (likelihood) return translate("risks.likelihoodScore", { score: formatInlineCount(likelihood) });
  if (impact) return translate("risks.impactScore", { score: formatInlineCount(impact) });
  return null;
}

/** Concise summary of active treatment controls and items when no treatment strategy is selected yet. */
export function treatmentActivitySummary(
  risk: Pick<Risk, "treatmentControlCount" | "treatmentItemCounts">,
): string | null {
  const controls = risk.treatmentControlCount ?? 0;
  const items = risk.treatmentItemCounts?.total ?? 0;
  const controlCount = controls > 0
    ? translate("risks.controlsCount", { count: controls, value: formatInlineCount(controls) })
    : null;
  const itemCount = items > 0
    ? translate("risks.itemsCount", { count: items, value: formatInlineCount(items) })
    : null;
  if (controlCount && itemCount) return translate("risks.treatmentCounts", { controlCount, itemCount });
  return controlCount ?? itemCount;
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
  const { t } = useTranslation("policies-risks-checks");
  if (risk.treatment) {
    return <Text>{treatmentStrategies[risk.treatment.strategy]}</Text>;
  }
  const activity = treatmentActivitySummary(risk);
  if (activity) {
    return (
      <TightStack>
        <Text>{activity}</Text>
        <Text type="supporting" color="secondary">{t("risks.strategyMissing")}</Text>
      </TightStack>
    );
  }
  return <Text color="secondary">{t("risks.notSet")}</Text>;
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
 * Whether a risk is in its resting state: open, assessed and treated without an acceptance, which `RiskStatusCell`
 * reads as `Active`. A register row draws no chip for it (DESIGN.md 2.6, rule 2); the record and the peek still do.
 */
export function isRestingRisk(risk: Risk): boolean {
  return !risk.closure && !risk.draft && risk.treatment?.strategy !== "accept";
}

/**
 * Concise, consistent status mark for a risk across the register, peek, and record Facts strip:
 * shows Closed when closed, Draft while a risk added from the common risks is not reassessed yet, the acceptance lifecycle (plus "No independent approver" whenever
 * self-approved, and concise owner sign-off distinction when awaiting or without governance approval)
 * when treated by Accept, and Active otherwise. Full approver/owner dates live on Acceptance and History.
 * `isOneLine` (a register row's end slot) puts "No independent approver" beside the state instead of under it.
 */
export function RiskStatusCell({ risk, isOneLine = false }: { risk: Risk; isOneLine?: boolean }) {
  const { t } = useTranslation("policies-risks-checks");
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
        ? t("risks.ownerSignedOff")
        : undefined;
      if (singleOperator && isOneLine) {
        return <LifecycleText kind="risk_acceptance" state={state} detail={t("exceptions.noIndependentApprover")} />;
      }
      if (singleOperator) {
        return (
          <TightStack>
            <LifecycleText kind="risk_acceptance" state={state} />
            <Text type="supporting" color="secondary">{t("exceptions.noIndependentApprover")}</Text>
          </TightStack>
        );
      }
      return <LifecycleText kind="risk_acceptance" state={state} detail={detail} />;
    }
    if (ownerAccepted) {
      return <LifecycleText kind="risk_acceptance" state="approved" detail={t("risks.ownerApproval")} />;
    }
    return <StatusMark form="attention" label={t("risks.needsAcceptance")} />;
  }
  return <LifecycleText kind="record" state="active" />;
}
