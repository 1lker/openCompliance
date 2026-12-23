import { auditText } from "../i18n/audit-review";
import { formatDate } from "../i18n/incidents-actions-registers";
import { todayUtc } from "../shared/reviewDates";
import { formatCount } from "../ui/format";
import type { FindingGrade, InternalAudit, InternalAuditFinding, ManagementReview, ManagementReviewAction } from "./types";

/**
 * What a record page says first: what is late, missing or still open, or else what the record holds. It never says only the
 * status, which the badge beside the title already shows.
 */
export type RecordOpening = {
  strong: string;
  calm: string[];
};

const NONCONFORMITIES: readonly FindingGrade[] = ["major_nonconformity", "minor_nonconformity"];

const say = (key: string, values: Record<string, string> = {}) => auditText(`opening.${key}`, values);
const count = (key: string, value: number) => auditText(`opening.${key}`, { count: value, total: formatCount(value) });

/**
 * `seesActions` is false for a shared revision, which may leave out links: a missing one is then no fact about the audit.
 * A pinned revision may have been followed by a later one, so it never says that the audit is late today. Whoever does not
 * manage the program only ever reads a shared revision, also at an address that names none.
 */
export function internalAuditOpening(audit: InternalAudit, findings: readonly InternalAuditFinding[], { seesActions, isPinned }: {
  seesActions: boolean;
  isPinned: boolean;
}): RecordOpening {
  const planned = { date: formatDate(audit.plannedDate) };
  const withoutAction = seesActions
    ? findings.filter((finding) => NONCONFORMITIES.includes(finding.grade) && finding.nonconformityIds.length === 0).length
    : 0;
  const unanswered = withoutAction > 0 ? [count("withoutAction", withoutAction)] : [];
  if (audit.status === "completed") {
    const [strong, ...calm] = [...unanswered, findings.length > 0 ? count("findings", findings.length) : say("noFindings")];
    return { strong, calm };
  }
  const soFar = findings.length > 0 ? count("findingsSoFar", findings.length) : say("noFindingsSoFar");
  if (isPinned) return { strong: say("pinnedAudit", planned), calm: audit.status === "in_progress" ? [soFar] : [] };
  if (audit.overdue) {
    return { strong: say("auditLate", planned), calm: audit.status === "in_progress" ? [...unanswered, soFar] : [] };
  }
  if (audit.status === "planned") {
    return { strong: audit.plannedDate === todayUtc() ? say("auditToday") : say("auditPlanned", planned), calm: [] };
  }
  const [strong, ...calm] = [...unanswered, soFar];
  return { strong, calm };
}

/** A pinned revision may have been followed by a later one, so it never says that something is late today. */
export function managementReviewOpening(review: ManagementReview, actions: readonly ManagementReviewAction[], isPinned: boolean): RecordOpening {
  if (review.status === "completed") {
    const open = actions.filter((action) => action.status === "open");
    const late = open.filter((action) => action.overdue).length;
    return {
      strong: isPinned && open.length > 0 ? count("pinnedActions", open.length)
        : late > 0 ? count("actionsLate", late)
          : open.length > 0 ? count("actionsOpen", open.length)
            : actions.length > 0 ? say("actionsDone") : say("noActions"),
      calm: [],
    };
  }
  const gaps = [
    review.pendingCount > 0 ? count("topics", review.pendingCount) : null,
    review.attendees.length === 0 ? say("noAttendees") : null,
  ].filter((sentence) => sentence !== null);
  const waiting = gaps.length > 0 ? gaps : [say("topicsCovered")];
  const date = { date: formatDate(review.reviewDate) };
  if (isPinned) return { strong: say("pinnedMeeting", date), calm: waiting };
  if (review.overdue) return { strong: say("reviewLate", date), calm: waiting };
  if (review.reviewDate === todayUtc()) return { strong: say("meetingToday"), calm: waiting };
  const [strong, ...calm] = [...waiting, say("meetingOn", date)];
  return { strong, calm };
}
