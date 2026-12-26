import { i18n } from "../i18n";
import { dateLabel, translate } from "../i18n/securityOperations";
import { isPreApproved } from "./constants";
import type { ChangeOutcome, ChangeRecord } from "./types";

/** The calm half says what waits or is missing; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** What a change's record page says first: where the change stands, then what still waits or is missing. */
export type ChangeOpening = {
  strong: string;
  calm: string[];
};

/** Whether the record holds an approval: its own, or the standing one of a standard change once it left its draft. */
export function isApprovalRecorded(record: ChangeRecord): boolean {
  return Boolean(record.approvedAt) || isPreApproved(record);
}

/** The notes an approver reads that nobody has written, by the names of their sections. */
function missingNotes(record: ChangeRecord): string | null {
  const missing = [
    { note: record.riskImpactNote, label: "changes.riskAndImpact" },
    { note: record.testingNote, label: "changes.testing" },
    { note: record.rollbackPlan, label: "changes.rollbackPlan" },
  ].filter(({ note }) => !note?.trim()).map(({ label }) => translate(label));
  return missing.length > 0
    ? translate("changes.opening.missing", { items: new Intl.ListFormat(i18n.language).format(missing) })
    : null;
}

function plannedSentence(record: ChangeRecord): string {
  if (!record.plannedAt) return translate("changes.opening.noPlan");
  const isPast = Date.parse(record.plannedAt) < Date.now();
  return translate(isPast ? "changes.opening.plannedPast" : "changes.opening.plannedFor", { date: dateLabel(record.plannedAt) });
}

const RESULT_KEYS: Record<ChangeOutcome, { implemented: string; closed: string; after: string }> = {
  successful: { implemented: "changes.opening.successful", closed: "changes.opening.closedSuccessful", after: "changes.opening.afterSuccessful" },
  rolled_back: { implemented: "changes.opening.rolledBack", closed: "changes.opening.closedRolledBack", after: "changes.opening.afterRolledBack" },
  failed: { implemented: "changes.opening.failed", closed: "changes.opening.closedFailed", after: "changes.opening.afterFailed" },
};

/** How the implementation came out, after a sentence that says something more pressing. */
function resultAfter(record: ChangeRecord): string {
  return translate(record.outcome ? RESULT_KEYS[record.outcome].after : "changes.opening.noOutcome");
}

/** An implemented change: a missing approval speaks before the result. */
function implementedOpening(record: ChangeRecord): ChangeOpening {
  const notClosed = translate("changes.opening.notClosed");
  if (record.implementedWithoutApproval && !isApprovalRecorded(record)) {
    return { strong: translate("changes.opening.withoutApproval"), calm: [resultAfter(record), notClosed] };
  }
  if (record.changeType === "emergency" && !record.approvedAt) {
    const isOverdue = record.emergencyApprovalStatus === "overdue";
    const due = record.emergencyApprovalDueAt;
    return {
      strong: translate(isOverdue ? "changes.opening.approvalOverdue" : "changes.opening.approvalPending"),
      calm: [
        due
          ? translate(isOverdue ? "changes.opening.wasDueBy" : "changes.opening.dueBy", { date: dateLabel(due, true) })
          : translate("changes.opening.noDeadline"),
        resultAfter(record),
      ],
    };
  }
  return {
    strong: translate(record.outcome ? RESULT_KEYS[record.outcome].implemented : "changes.opening.implemented"),
    calm: [
      record.outcome ? null : translate("changes.opening.noOutcome"),
      isApprovalRecorded(record) ? null : translate("changes.opening.noApproval"),
      notClosed,
    ].filter((sentence) => sentence !== null),
  };
}

function closedOpening(record: ChangeRecord): ChangeOpening {
  return {
    strong: translate(record.outcome ? RESULT_KEYS[record.outcome].closed : "changes.opening.closed"),
    calm: [
      isApprovalRecorded(record) ? null : translate("changes.opening.noApproval"),
      record.emergencyApprovalStatus === "approved_late" ? translate("changes.opening.approvedLate") : null,
      record.outcome ? null : translate(record.implementedAt ? "changes.opening.noOutcome" : "changes.opening.noImplementation"),
    ].filter((sentence) => sentence !== null),
  };
}

function openingOf(record: ChangeRecord, hasNoApprover: boolean): ChangeOpening {
  const missing = missingNotes(record);
  const withMissing = (...sentences: string[]) => missing ? [...sentences, missing] : sentences;
  switch (record.state) {
    case "draft":
      return { strong: translate("changes.opening.draft"), calm: withMissing(plannedSentence(record)) };
    case "awaiting_approval":
      return {
        strong: translate("changes.opening.waits"),
        calm: withMissing(hasNoApprover ? translate("changes.opening.noApprover") : plannedSentence(record)),
      };
    case "approved":
      return {
        strong: translate(record.changeType === "standard" ? "changes.opening.preApproved" : "changes.opening.approved"),
        calm: [plannedSentence(record)],
      };
    case "implemented":
    case "implemented_without_approval":
      return implementedOpening(record);
    case "rejected":
      return record.implementedAt
        ? { strong: translate("changes.opening.rejectedAfter"), calm: [resultAfter(record)] }
        : { strong: translate("changes.opening.rejected"), calm: [translate("changes.opening.neverImplemented")] };
    case "closed":
      return closedOpening(record);
    case "not_carried_out":
      return { strong: translate("changes.opening.notCarriedOut"), calm: [] };
  }
}

/** Where a change stands, true in every state, from what its record holds. */
export function changeOpening(record: ChangeRecord, hasNoApprover: boolean): ChangeOpening {
  const { strong, calm } = openingOf(record, hasNoApprover);
  return { strong, calm: calm.slice(0, WAITING_MAX) };
}
