import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { ItemLines } from "../ui/layout";
import { StatusMark, type StatusForm, type StatusTextSize } from "../ui/status/StatusMark";
import {
  CHANGE_OUTCOME_LABELS,
  CHANGE_STATE_LABELS,
  EMERGENCY_APPROVAL_STATUS_LABELS,
} from "./constants";
import type { ChangeOutcome, ChangeRecord, ChangeState, EmergencyApprovalStatus } from "./types";

const STATE_FORMS: Record<ChangeState, Exclude<StatusForm, "badge">> = {
  draft: "plain",
  awaiting_approval: "progress",
  approved: "done",
  implemented: "done",
  implemented_without_approval: "attention",
  closed: "plain",
  rejected: "plain",
};

const OUTCOME_FORMS: Record<ChangeOutcome, Exclude<StatusForm, "badge">> = {
  successful: "done",
  rolled_back: "attention",
  failed: "failure",
};

const EMERGENCY_FORMS: Record<Exclude<EmergencyApprovalStatus, "not_applicable">, Exclude<StatusForm, "badge">> = {
  pending: "progress",
  overdue: "attention",
  approved: "done",
  approved_on_time: "done",
  approved_late: "attention",
  rejected: "plain",
};

/**
 * Renders a change record's lifecycle state using the shared StatusMark vocabulary (DESIGN.md 2.1).
 * `implemented_without_approval` uses the warning attention form, and closed records that were
 * implemented without approval preserve a warning indicator so the audit flag never disappears.
 */
export function ChangeStateText({
  state,
  implementedWithoutApproval = false,
  detail,
}: {
  state: ChangeState;
  implementedWithoutApproval?: boolean;
  detail?: ReactNode;
}) {
  const form = STATE_FORMS[state];
  const label = CHANGE_STATE_LABELS[state];
  const stateMark = form === "plain"
    ? <StatusMark form="plain" label={label} detail={detail} />
    : <StatusMark form={form} label={label} detail={detail} />;
  if (!implementedWithoutApproval || state === "implemented_without_approval") {
    return stateMark;
  }
  return (
    <ItemLines>
      {stateMark}
      <StatusMark form="attention" size="supporting" label={CHANGE_STATE_LABELS.implemented_without_approval} />
    </ItemLines>
  );
}

/** Renders a change implementation outcome without badges (DESIGN.md 2.3). */
export function ChangeOutcomeText({ outcome, detail }: { outcome: ChangeOutcome; detail?: ReactNode }) {
  return <StatusMark form={OUTCOME_FORMS[outcome]} label={CHANGE_OUTCOME_LABELS[outcome]} detail={detail} />;
}

/** Renders the server-computed retrospective approval state for an emergency change. */
export function EmergencyApprovalStatusText({
  status,
  dueAt,
  detail,
  size,
}: {
  status: EmergencyApprovalStatus;
  dueAt?: string | null;
  detail?: ReactNode;
  size?: StatusTextSize;
}) {
  if (status === "not_applicable") return null;
  const resolvedDetail = detail !== undefined
    ? detail
    : status === "pending" && dueAt === null
      ? "no due time"
      : undefined;
  return (
    <StatusMark
      form={EMERGENCY_FORMS[status]}
      label={EMERGENCY_APPROVAL_STATUS_LABELS[status]}
      detail={resolvedDetail}
      size={size}
    />
  );
}

/** An implemented emergency change still waiting for its follow-up approval, whose review clock the row shows. */
function awaitsEmergencyReview(record: ChangeRecord): boolean {
  return record.changeType === "emergency"
    && record.state === "implemented"
    && record.approvedAt === null
    && record.emergencyApprovalStatus !== "not_applicable";
}

/**
 * The follow-up review's clock, beside an awaiting emergency change's status: when the review is due, in primary ink
 * once the server says it is overdue. A review with no due time says so; an overdue one with none needs no more than its
 * status.
 */
function reviewClock(record: ChangeRecord): ReactNode {
  const dueAt = record.emergencyApprovalDueAt;
  if (record.emergencyApprovalStatus === "overdue") {
    return dueAt ? <Text as="span" color="primary">was due <DateText value={dueAt} withTime /></Text> : null;
  }
  if (record.emergencyApprovalStatus === "pending") {
    return dueAt ? <>due <DateText value={dueAt} withTime /></> : "no due time";
  }
  return null;
}

/**
 * A register row's one status mark, on one line in the end slot of the title line. An implemented emergency change
 * shows its follow-up review state with when the review is due; a closed change implemented without approval keeps
 * the attention form, with "without approval" as the mark's detail in primary ink (a change that ran without approval
 * is a finding), so the audit flag never leaves the row.
 */
export function ChangeRowStatus({ record }: { record: ChangeRecord }) {
  if (awaitsEmergencyReview(record)) {
    return <EmergencyApprovalStatusText status={record.emergencyApprovalStatus} detail={reviewClock(record)} />;
  }
  if (record.implementedWithoutApproval && record.state !== "implemented_without_approval") {
    return (
      <StatusMark
        form="attention"
        label={CHANGE_STATE_LABELS[record.state]}
        detail={<Text as="span" color="primary">without approval</Text>}
      />
    );
  }
  return <ChangeStateText state={record.state} />;
}

/**
 * The one date of a register row, under its status: the date "Latest date" and "Earliest date" order the register by.
 * That is when the change ran, else when it is planned, else when it was recorded, whatever the change's state, so an
 * emergency change awaiting its review reads the same way (its review's due time is in its status).
 */
export function changeScheduleFact(record: ChangeRecord): ReactNode {
  if (record.actualAt) return <>Actual <DateText value={record.actualAt} withTime /></>;
  if (record.plannedAt) return <>Planned <DateText value={record.plannedAt} withTime /></>;
  return <>Recorded <DateText value={record.createdAt} withTime /></>;
}
