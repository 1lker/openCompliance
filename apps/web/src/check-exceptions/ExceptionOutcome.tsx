import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { formatCount, formatDate } from "../ui/format";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/Person";
import type { CheckException, ExceptionResponse } from "./transport";

type Say = TFunction<"policies-risks-checks">;

/** Until when another approved exception accepts this whole failed result; undefined when none does. */
function acceptedElsewhereUntil({ coveredBy, earlier }: ExceptionResponse, { id, checkId }: CheckException): string | undefined {
  if (coveredBy && coveredBy.exceptionId !== id) return coveredBy.expiresAt;
  return earlier.find((other) => other.id !== id && other.state === "approved" && other.checkId === checkId && !other.acceptedResources)?.expiresAt;
}

function opening(t: Say, data: ExceptionResponse, exception: CheckException): { lead: string; rest?: string } {
  const { state, acceptedResources: named, decision } = exception;
  const until = { date: formatDate(exception.expiresAt) };
  const ofNamed = named && { count: named.length, value: formatCount(named.length), ...until };
  const lead = {
    pending: () => t("exceptions.say.pending", { date: formatDate(exception.proposedAt) }),
    approved: () => ofNamed ? t("exceptions.say.approvedNamed", ofNamed) : t("exceptions.say.approved", until),
    rejected: () => t("exceptions.say.rejected"),
    withdrawn: () => t("exceptions.say.withdrawn"),
    expired: () => ofNamed ? t("exceptions.say.expiredNamed", ofNamed) : t("exceptions.say.expired", until),
    lapsed: () => t("exceptions.say.lapsed", until),
    undecidable: () => t("exceptions.say.undecidable"),
  }[state]();
  const isPending = state === "pending";
  const isInForce = state === "approved";
  const notNamed = named ? data.failingResources.filter(({ id }) => !named.some((resource) => resource.id === id)).length : 0;
  const elsewhere = isInForce ? undefined : acceptedElsewhereUntil(data, exception);
  const rest = [
    isPending && (ofNamed ? t("exceptions.say.asksNamed", ofNamed) : t("exceptions.say.asks", until)),
    (isInForce || isPending) && notNamed > 0 && t("exceptions.say.notNamed", { count: notNamed, value: formatCount(notNamed) }),
    // Every failed resource is named, and the server still refuses: the run did not read everything.
    (isInForce || isPending) && named && notNamed === 0 && data.namesEveryFailure === false && t("exceptions.say.runIncomplete"),
    isInForce && named && notNamed === 0 && data.namesEveryFailure !== false && t("exceptions.say.onlyNamed"),
    (isInForce || state === "expired") && decision?.singleOperator && t("exceptions.say.alone"),
    elsewhere && t("exceptions.say.other", { date: formatDate(elsewhere) }),
    data.laterPass && (isInForce ? t("exceptions.say.passedEnds") : (isPending || state === "expired") && t("exceptions.say.passed")),
  ].filter(Boolean).join(" ");
  return { lead, rest: rest || undefined };
}

/** The first thing on an exception's page: whether the failed result is accepted and until when, then its steps. */
export function ExceptionOutcome({ data }: { data: ExceptionResponse }) {
  const { t } = useTranslation("policies-risks-checks");
  const { exception } = data;
  if (!exception) return null;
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
    <OutcomePanel {...opening(t, data, exception)}>
      {steps.length > 1 && <OutcomeSteps label={t("exceptions.say.steps")} steps={steps} />}
    </OutcomePanel>
  );
}
