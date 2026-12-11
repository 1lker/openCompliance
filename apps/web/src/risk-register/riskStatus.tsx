import { Text } from "@astryxdesign/core/Text";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { InlineFact, InlineFacts, TightStack } from "../ui/layout";
import { lifecycleEntry, LifecycleText } from "../ui/status/LifecycleText";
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

/** Treatment strategy label, or null when no plan is recorded. */
export function riskTreatmentLabel(risk: Pick<Risk, "treatment">): string | null {
  return risk.treatment ? treatmentStrategies[risk.treatment.strategy] : null;
}

/** Concise summary of acceptance state for peek navigation rows. */
export function riskAcceptanceSummary(risk: Risk): string | undefined {
  if (risk.treatment?.strategy !== "accept") return undefined;
  if (risk.acceptance) return lifecycleEntry("risk_acceptance", risk.acceptance.state).label;
  if (risk.ownerAcceptance) return "Accepted by owner";
  return "Needs acceptance";
}

/**
 * Quiet status mark for a risk: uses the acceptance lifecycle when the risk is treated by accepting it
 * (keeping independent governance acceptance and owner residual-risk sign-off explicitly distinguished),
 * and the neutral active record mark otherwise. Never draws a Badge.
 */
export function RiskStatusCell({ risk, compact = false }: { risk: Risk; compact?: boolean }) {
  if (risk.treatment?.strategy === "accept") {
    const ownerAccepted = risk.ownerAcceptance ?? null;
    if (risk.acceptance) {
      const { state, decision } = risk.acceptance;
      if (compact) {
        return <LifecycleText kind="risk_acceptance" state={state} />;
      }
      const decisionLine = (state === "approved" || state === "rejected") && decision ? (
        <InlineFacts>
          <InlineFact>
            {decision.decision === "approved" ? "Approved by" : "Rejected by"}{" "}
            {personInSentence(decision.decidedBy ?? decision.decidedByMemberId)}
          </InlineFact>
          <InlineFact><DateText value={decision.decidedAt} /></InlineFact>
        </InlineFacts>
      ) : null;
      const ownerLine = ownerAccepted ? (
        <InlineFacts>
          <InlineFact>Owner sign-off: {personInSentence(ownerAccepted.acceptedBy ?? ownerAccepted.acceptedByMemberId)}</InlineFact>
          <InlineFact><DateText value={ownerAccepted.acceptedAt} /></InlineFact>
        </InlineFacts>
      ) : null;
      return (
        <TightStack>
          <LifecycleText kind="risk_acceptance" state={state} />
          {decisionLine}
          {ownerLine}
        </TightStack>
      );
    }
    if (ownerAccepted) {
      if (compact) {
        return <LifecycleText kind="risk_acceptance" state="approved" detail="owner sign-off" />;
      }
      return (
        <TightStack>
          <LifecycleText kind="risk_acceptance" state="approved" detail="owner sign-off" />
          <InlineFacts>
            <InlineFact>{personInSentence(ownerAccepted.acceptedBy ?? ownerAccepted.acceptedByMemberId)}</InlineFact>
            <InlineFact><DateText value={ownerAccepted.acceptedAt} /></InlineFact>
          </InlineFacts>
        </TightStack>
      );
    }
    return <Text color="secondary">Needs acceptance</Text>;
  }
  return <LifecycleText kind="record" state="active" />;
}
