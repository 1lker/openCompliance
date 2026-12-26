import { useTranslation } from "react-i18next";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { inOrderOfEvents } from "../ui/layout/outcomeStepOrder";
import { personName, type PersonRecord } from "../ui/Person";
import { changeOpening, isApprovalRecorded } from "./openingSentence";
import type { ChangeRecordTab } from "./route";
import type { ChangeRecord } from "./types";

/** The section that says who approved or rejected the change, and who closed it. */
export const CHANGE_APPROVAL_ID = "change-approval";

/**
 * Where a change stands, first on its record page: one sentence, then the steps from its submission to its closing. An
 * emergency change is approved after it was implemented, so its steps follow the order things happened in.
 */
export function ChangeOutcome({ record, hasNoApprover, onSelectTab }: {
  record: ChangeRecord;
  /** Whether the workspace is known to have nobody else who may approve this change. */
  hasNoApprover: boolean;
  onSelectTab: (tab: ChangeRecordTab) => void;
}) {
  const { t } = useTranslation("security-operations");
  const { strong, calm } = changeOpening(record, hasNoApprover);
  const { state } = record;
  const isDraft = state === "draft";
  const isImplemented = Boolean(record.implementedAt);
  const isClosed = state === "closed";
  const approval: OutcomeStep["target"] = { sectionId: CHANGE_APPROVAL_ID };
  const implementation: OutcomeStep["target"] = { onSelect: () => onSelectTab("implementation") };
  const by = (person: PersonRecord | null) => person ? personName(person) : undefined;

  const submitted: OutcomeStep[] = record.submittedAt
    ? [{ key: "submitted", label: t("changes.submitted"), state: "done", date: record.submittedAt, note: by(record.submittedBy) }]
    : isDraft ? [{ key: "submitted", label: t("changes.submitted"), state: "now", note: t("changes.opening.notSubmitted") }] : [];

  const approvalStep = (): OutcomeStep | null => {
    if (record.rejectedAt) {
      return { key: "approval", label: t("changes.rejected"), state: "done", date: record.rejectedAt, note: by(record.rejectedBy), target: approval };
    }
    const label = t(record.changeType === "standard" ? "changes.preApproved" : "changes.approved");
    if (isApprovalRecorded(record)) {
      return { key: "approval", label, state: "done", date: record.approvedAt, note: by(record.approvedBy), target: approval };
    }
    // A standard change is approved in advance: nothing waits for an approver.
    if (isDraft) return record.changeType === "standard" ? null : { key: "approval", label, state: "todo", target: approval };
    if (isClosed || record.implementedWithoutApproval) {
      return { key: "approval", label, state: "todo", note: t("changes.notRecorded"), target: approval };
    }
    return {
      key: "approval", label, state: record.emergencyApprovalStatus === "overdue" ? "late" : "now",
      date: record.emergencyApprovalDueAt, isDue: true, note: t("changes.notApproved"), target: approval,
    };
  };
  const implemented: OutcomeStep[] = isImplemented
    ? [{
      key: "implemented", label: t("changes.implemented"), state: "done", date: record.actualAt ?? record.implementedAt,
      note: by(record.implementedBy), target: implementation,
    }]
    : state === "rejected" || state === "not_carried_out" ? []
      : isClosed ? [{ key: "implemented", label: t("changes.implemented"), state: "todo", note: t("changes.notRecorded"), target: implementation }]
        : [{
          key: "implemented", label: t("changes.implemented"), state: state === "approved" ? "now" : "todo",
          note: state === "approved" ? t("changes.opening.stepNotImplemented") : undefined, target: implementation,
        }];
  const closed: OutcomeStep[] = isClosed
    ? [{ key: "closed", label: t("changes.closed"), state: "done", date: record.closedAt, note: by(record.closedBy), target: approval }]
    : state === "not_carried_out"
      ? [{ key: "not_carried_out", label: t("changes.notCarriedOut"), state: "done", date: record.closedAt, note: by(record.closedBy), target: approval }]
      : state === "rejected" ? [] : [{ key: "closed", label: t("changes.closed"), state: "todo" }];

  const decidedAt = record.approvedAt ?? record.rejectedAt;
  const isApprovedAfter = record.changeType === "emergency" && record.implementedAt !== null
    && (decidedAt === null || Date.parse(decidedAt) > Date.parse(record.implementedAt));
  const decision = [approvalStep()].filter((step) => step !== null);
  const steps = isApprovedAfter
    ? [...submitted, ...implemented, ...decision, ...closed]
    : [...submitted, ...decision, ...implemented, ...closed];
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      <OutcomeSteps label={t("changes.opening.steps")} steps={inOrderOfEvents(steps)} />
    </OutcomePanel>
  );
}
