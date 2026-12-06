import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { personInSentence } from "../program-scope/ScopeRecords";
import { riskAcceptanceStateLabels } from "./acceptance";
import { riskLevels, treatmentStrategies, type Risk } from "./transport";

/** Concise likelihood and impact pair for a table cell whose header names both. */
export function riskRatingPair(risk: Pick<Risk, "likelihood" | "impact">): string | null {
  if (!risk.likelihood && !risk.impact) return null;
  const likelihood = risk.likelihood ? riskLevels[risk.likelihood] : "Not assessed";
  const impact = risk.impact ? riskLevels[risk.impact] : "Not assessed";
  return `${likelihood} · ${impact}`;
}

/** Self-describing rating phrase for stacked rows and history lines without column headers. */
export function riskRatingSentence(risk: Pick<Risk, "likelihood" | "impact">): string | null {
  const parts: string[] = [];
  if (risk.likelihood) parts.push(`Likelihood ${riskLevels[risk.likelihood]}`);
  if (risk.impact) parts.push(`Impact ${riskLevels[risk.impact]}`);
  return parts.length > 0 ? parts.join(" · ") : null;
}

/** Treatment strategy label, or null when no plan is recorded. */
export function riskTreatmentLabel(risk: Pick<Risk, "treatment">): string | null {
  return risk.treatment ? treatmentStrategies[risk.treatment.strategy] : null;
}

/** Concise summary of acceptance state for peek navigation rows. */
export function riskAcceptanceSummary(risk: Risk): string | undefined {
  if (risk.treatment?.strategy !== "accept") return undefined;
  if (risk.acceptance) return riskAcceptanceStateLabels[risk.acceptance.state];
  if (risk.ownerAcceptance) return "Accepted by owner";
  return "Needs acceptance";
}

/**
 * Quiet status mark for a risk: uses the acceptance lifecycle when the risk is treated by accepting it
 * (naming who accepted and when for owner residual-risk acceptance or approved acceptance),
 * and the neutral active record mark otherwise. Never draws a Badge.
 */
export function RiskStatusCell({ risk }: { risk: Risk }) {
  if (risk.treatment?.strategy === "accept") {
    const ownerAccepted = risk.ownerAcceptance ?? null;
    if (risk.acceptance) {
      const { decision } = risk.acceptance;
      return (
        <VStack gap={0.5}>
          <LifecycleText kind="risk_acceptance" state={risk.acceptance.state} />
          {ownerAccepted ? (
            <Text type="supporting" color="secondary">
              Accepted by {personInSentence(ownerAccepted.acceptedBy ?? ownerAccepted.acceptedByMemberId)} ·{" "}
              <DateText value={ownerAccepted.acceptedAt} withTime />
            </Text>
          ) : risk.acceptance.state === "approved" && decision ? (
            <Text type="supporting" color="secondary">
              {personInSentence(decision.decidedBy ?? decision.decidedByMemberId)} · <DateText value={decision.decidedAt} />
            </Text>
          ) : null}
        </VStack>
      );
    }
    if (ownerAccepted) {
      return (
        <VStack gap={0.5}>
          <LifecycleText kind="risk_acceptance" state="approved" />
          <Text type="supporting" color="secondary">
            Accepted by {personInSentence(ownerAccepted.acceptedBy ?? ownerAccepted.acceptedByMemberId)} ·{" "}
            <DateText value={ownerAccepted.acceptedAt} withTime />
          </Text>
        </VStack>
      );
    }
    return <Text type="body" color="secondary">Needs acceptance</Text>;
  }
  return <LifecycleText kind="record" state="active" />;
}
