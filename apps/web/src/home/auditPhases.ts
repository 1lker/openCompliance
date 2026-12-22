import { i18n } from "../i18n";
import type { AuditEngagement } from "../audit-engagements/types";
import { phaseName } from "../audit-engagements/EngagementPlan";
import type { EngagementPhases } from "../audit-engagements/phasesTransport";
import { formatDate } from "../ui/format";
import type { PhaseStep } from "../ui/layout";

const t = i18n.getFixedT(null, "shell-home");

const phases = () => [t("home.preparation"), t("home.auditPeriod"), t("home.auditorReview"), t("home.report")] as const;

/**
 * Which phase the audit is in, from what the server says about it, never from this device's clock: its period has
 * not started, is running or has ended, and the audit is completed once the auditor closes it.
 */
export function auditPhase(audit: Pick<AuditEngagement, "periodState" | "completedAt" | "state">): number {
  if (audit.completedAt || audit.state === "completed") return phases().length;
  if (audit.periodState === "ended") return 2;
  if (audit.periodState === "in_progress") return 1;
  return 0;
}

/** The four general phases of an audit without a plan of its own, the current one marked. */
export function generalSteps(audit: AuditEngagement): PhaseStep[] {
  const current = auditPhase(audit);
  return phases().map((name, index) => ({ key: name, name, state: index < current ? "done" : index === current ? "current" : "next" }));
}

const STEP_STATES = { done: "done", in_progress: "current", late: "late", upcoming: "next", no_requests: "next" } as const;

/** The audit's own plan, each phase with the date that matters to it: its last day while open, its first while ahead. */
export function planSteps(plan: EngagementPhases, assurance: AuditEngagement["assuranceType"]): PhaseStep[] {
  return plan.phases.map((phase) => {
    const state = STEP_STATES[phase.status];
    return {
      key: phase.kind,
      name: phaseName(phase.kind, assurance),
      state,
      note: state === "late" ? t("home.wasDueDate", { date: formatDate(phase.endsOn) })
        : state === "current" ? t("home.untilDate", { date: formatDate(phase.endsOn) })
          : phase.status === "upcoming" ? t("home.fromDate", { date: formatDate(phase.startsOn) }) : undefined,
    };
  });
}

/**
 * The phase Home counts to: a late one first, as the work that needs someone now, else the first whose work is still
 * open; -1 when none is. A phase in which nothing was asked for is over.
 */
export function currentPhaseIndex(plan: EngagementPhases): number {
  const late = plan.phases.findIndex((phase) => phase.status === "late");
  return late >= 0 ? late : plan.phases.findIndex((phase) => phase.status !== "done" && phase.status !== "no_requests");
}
