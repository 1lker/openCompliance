import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { formatCount, formatDate } from "../ui/format";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/Person";
import type { CheckException, LaterPass } from "./transport";

type Say = TFunction<"policies-risks-checks">;

function opening(t: Say, exception: CheckException, laterPass: LaterPass | null): { lead: string; rest?: string } {
  const { state, acceptedResources, decision } = exception;
  const until = { date: formatDate(exception.expiresAt) };
  const lead = {
    pending: () => t("exceptions.say.pending", { date: formatDate(exception.proposedAt) }),
    approved: () => t("exceptions.say.approved", until),
    rejected: () => t("exceptions.say.rejected"),
    withdrawn: () => t("exceptions.say.withdrawn"),
    expired: () => t("exceptions.say.expired", until),
    lapsed: () => t("exceptions.say.lapsed", until),
    undecidable: () => t("exceptions.say.undecidable"),
  }[state]();
  const isOrWasInForce = state === "approved" || state === "expired";
  const rest = [
    state === "pending" && t("exceptions.say.asks", until),
    (isOrWasInForce || state === "pending") && acceptedResources
      && t("exceptions.say.partial", { count: acceptedResources.length, value: formatCount(acceptedResources.length) }),
    isOrWasInForce && decision?.singleOperator && t("exceptions.say.alone"),
    (isOrWasInForce || state === "pending") && laterPass && t("exceptions.say.passed"),
  ].filter(Boolean).join(" ");
  return { lead, rest: rest || undefined };
}

/** The first thing on an exception's page: whether the failed result is accepted and until when, then its steps. */
export function ExceptionOutcome({ exception, laterPass }: { exception: CheckException; laterPass: LaterPass | null }) {
  const { t } = useTranslation("policies-risks-checks");
  const { state, proposedBy, decision } = exception;
  const steps: OutcomeStep[] = [
    { key: "proposed", label: t("exceptions.say.proposed"), state: "done", date: exception.proposedAt, note: proposedBy && personName(proposedBy) },
  ];
  if (decision) {
    steps.push({
      key: "decided", label: t(decision.decision === "approved" ? "exceptions.approved" : "exceptions.rejected"), state: "done",
      date: decision.decidedAt, note: decision.decidedBy && personName(decision.decidedBy),
    });
  } else if (state === "pending") {
    steps.push({ key: "decided", label: t("exceptions.decision"), state: "now" });
  }
  if (state === "approved" || state === "expired" || state === "pending") {
    steps.push({ key: "ends", label: t("exceptions.say.ends"), state: state === "expired" ? "done" : "todo", date: exception.expiresAt });
  }
  return (
    <OutcomePanel {...opening(t, exception, laterPass)}>
      {steps.length > 1 && <OutcomeSteps label={t("exceptions.say.steps")} steps={steps} />}
    </OutcomePanel>
  );
}
