import { i18n } from "../i18n";
import type { NextAuditMilestone } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { phaseName } from "../audit-engagements/EngagementPlan";
import type { PhaseKind } from "../audit-engagements/phasesTransport";
import { formatDate } from "../ui/format";

const t = i18n.getFixedT(null, "shell-home");

const PHASES: ReadonlySet<string> = new Set<PhaseKind>(["planning", "observation", "evidence", "fieldwork", "follow_ups", "report"]);

/** The phase a `phase_ends` milestone names, by its general name: the milestone does not carry the audit's type. */
function milestonePhase(milestone: NextAuditMilestone): string {
  return milestone.phase && PHASES.has(milestone.phase) ? phaseName(milestone.phase as PhaseKind, undefined) : t("milestone.phase");
}

/** The milestone's kind and date on their own, for the Next audit tile: "Period ends 31 Dec 2026". */
export function milestoneDate(milestone: NextAuditMilestone): string {
  const date = formatDate(milestone.date);
  switch (milestone.kind) {
    case "as_of":
      return t("milestone.asOf", { date });
    case "period_starts":
      return t("milestone.starts", { date });
    case "period_ends":
      return t("milestone.ends", { date: formatDate(dayBefore(milestone.date)) });
    case "access_starts":
      return t("milestone.accessStarts", { date });
    case "access_ends":
      return t("milestone.accessEnds", { date });
    case "phase_ends":
      return t("milestone.phaseEnds", { date, phase: milestonePhase(milestone) });
  }
}
