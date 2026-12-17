import { i18n } from "../i18n";
import type { AuditEngagement } from "../audit-engagements/types";
import { phaseName } from "../audit-engagements/EngagementPlan";
import type { EngagementPhases } from "../audit-engagements/phasesTransport";
import { formatDate } from "../ui/format";
import { PhaseTrack } from "../ui/layout";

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

/**
 * The next audit's phases in order (Home's audit-phase track): preparation until the period starts, the period itself,
 * the auditor's review of the items, then the report, as one horizontal track with the current phase marked. Where the
 * four names do not fit, only the current one is named under the track.
 */
export function AuditPhases({ audit }: { audit: AuditEngagement }) {
  return <PhaseTrack steps={phases()} current={auditPhase(audit)} label={t("home.auditPhases")} />;
}

const TRACK_STATES = { done: "done", in_progress: "current", late: "late", upcoming: "next", no_requests: "next" } as const;

/**
 * The audit's own plan as the track (DESIGN.md pattern 4): each phase in its own state, the phase the tile counts to
 * named under it, and the first day of the next phase that has not started.
 */
export function AuditPlanTrack({ plan, assurance }: { plan: EngagementPhases; assurance: AuditEngagement["assuranceType"] }) {
  const current = currentPhaseIndex(plan);
  const next = plan.phases.find((phase, index) => index !== current && phase.status === "upcoming");
  return (
    <PhaseTrack
      steps={plan.phases.map((phase) => phaseName(phase.kind, assurance))}
      states={plan.phases.map((phase) => TRACK_STATES[phase.status])}
      current={current < 0 ? plan.phases.length : current}
      label={t("home.auditPhases")}
      note={next && t("home.nextPhase", { phase: phaseName(next.kind, assurance), date: formatDate(next.startsOn) })}
    />
  );
}

/**
 * The phase Home counts to: a late one first, as the work that needs someone now, else the first whose work is still
 * open; -1 when none is. A phase in which nothing was asked for is over.
 */
export function currentPhaseIndex(plan: EngagementPhases): number {
  const late = plan.phases.findIndex((phase) => phase.status === "late");
  return late >= 0 ? late : plan.phases.findIndex((phase) => phase.status !== "done" && phase.status !== "no_requests");
}
