import { formatCount, formatDate, formatDateTime, translate } from "../i18n/incidents-actions-registers";
import { formatDuration } from "../ui/format";
import { exerciseResult } from "./exercise";
import { reportIsDueFirst, reportSentence } from "./reporting/words";
import type { IncidentDetail } from "./types";

export type FollowUpCounts = { open: number; overdue: number; total: number };

export function followUpCounts(incident: Pick<IncidentDetail, "followUpItems" | "openFollowUpCount">): FollowUpCounts {
  const open = incident.followUpItems.filter((item) => item.status === "open");
  return {
    open: Math.max(open.length, incident.openFollowUpCount),
    overdue: open.filter((item) => item.overdue).length,
    total: Math.max(incident.followUpItems.length, incident.openFollowUpCount),
  };
}

/** How long after detection a state was reached, or on which day when the two times are not in order. */
function reached(key: "contained" | "resolved", incident: IncidentDetail, at: string): string {
  const after = formatDuration(incident.detectedAt, at);
  return after ? translate(`incidentOutcome.${key}After`, { duration: after }) : translate(`incidentOutcome.${key}On`, { date: formatDate(at, true) });
}

/** Where the incident itself stands, from its recorded times only: a time nobody recorded is said to be missing. */
function progress(incident: IncidentDetail, asOf: string): string {
  if (incident.state === "resolved") {
    return incident.resolvedAt ? reached("resolved", incident, incident.resolvedAt) : translate("incidentOutcome.resolvedNoTime");
  }
  if (incident.containedAt) return reached("contained", incident, incident.containedAt);
  if (incident.state === "contained") return translate("incidentOutcome.containedNoTime");
  const since = formatDuration(incident.detectedAt, asOf);
  return since ? translate("incidentOutcome.notContained", { duration: since }) : translate("incidentOutcome.noContainment");
}

/**
 * What an incident came to or still needs, in one or two sentences. The notification or report to an authority that is due
 * first speaks first while its deadline runs or has passed, then an exercise's result, then the incident's own state. `closeBlocker` is what still keeps a resolved one from closing.
 */
export function incidentSentence(incident: IncidentDetail, asOf: string, closeBlocker?: string): { lead: string; rest?: string } {
  const breach = incident.breachAssessment ?? incident.breach;
  const followUps = followUpCounts(incident);
  const openFollowUps = followUps.open > 0
    ? translate("incidentOutcome.followUpsOpen", { count: followUps.open, value: formatCount(followUps.open) })
    : undefined;
  if (incident.state === "closed") {
    if (incident.exercise && !incident.exercise.approval) {
      return { lead: translate("incidentOutcome.exerciseWaits"), rest: translate("someoneOtherThanTheOwnerApproves") };
    }
    const lead = incident.closedAt ? translate("incidentOutcome.closedOn", { date: formatDate(incident.closedAt, true) }) : translate("incidentOutcome.closed");
    const after = incident.closedAt ? formatDuration(incident.detectedAt, incident.closedAt) : undefined;
    return {
      lead,
      rest: ([incident.nextReport && reportSentence(incident.nextReport), openFollowUps].filter(Boolean).join(" ") || undefined)
        ?? (followUps.total > 0 ? translate("incidentOutcome.followUpsDone") : after ? translate("incidentOutcome.closedAfter", { duration: after }) : undefined),
    };
  }
  if (incident.nextReport && reportIsDueFirst(incident.nextReport, breach)) {
    return { lead: reportSentence(incident.nextReport), rest: progress(incident, asOf) };
  }
  if (breach?.clockState === "past_deadline" && breach.notificationDeadlineAt) {
    return {
      lead: translate("incidentOutcome.deadlinePassed", { date: formatDateTime(breach.notificationDeadlineAt) }),
      rest: translate("incidentOutcome.noNotification"),
    };
  }
  const now = progress(incident, asOf);
  if ((breach?.clockState === "due_soon" || breach?.clockState === "pending") && breach.notificationDeadlineAt) {
    return { lead: translate("incidentOutcome.deadline", { date: formatDateTime(breach.notificationDeadlineAt) }), rest: now };
  }
  if (breach?.clockState === "unstarted") return { lead: translate("incidentOutcome.clockNotStarted"), rest: translate("incidentOutcome.noAwareness") };
  const result = incident.isExercise ? exerciseResult(incident.exercise) : undefined;
  if (result) return { lead: result, rest: closeBlocker ?? [now, openFollowUps].filter(Boolean).join(" ") };
  return {
    lead: now,
    rest: closeBlocker ?? openFollowUps
      ?? (incident.state === "resolved" ? translate("incidentOutcome.notClosed") : incident.containedAt ? translate("incidentOutcome.notResolved") : undefined),
  };
}
