import type { ReactNode } from "react";
import { StatusMark, type StatusForm } from "../ui/status/StatusMark";
import {
  CHANGE_OUTCOME_LABELS,
  CHANGE_STATE_LABELS,
  EMERGENCY_APPROVAL_STATUS_LABELS,
} from "./constants";
import type { ChangeOutcome, ChangeState, EmergencyApprovalStatus } from "./types";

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
  approved_on_time: "done",
  approved_late: "attention",
};

/**
 * Renders a change record's lifecycle state using the shared StatusMark vocabulary (DESIGN.md 2.1).
 * `implemented_without_approval` uses the warning attention form so unauthorized changes stand out clearly.
 */
export function ChangeStateText({ state, detail }: { state: ChangeState; detail?: ReactNode }) {
  const form = STATE_FORMS[state];
  const label = CHANGE_STATE_LABELS[state];
  return form === "plain"
    ? <StatusMark form="plain" label={label} detail={detail} />
    : <StatusMark form={form} label={label} detail={detail} />;
}

/** Renders a change implementation outcome without badges (DESIGN.md 2.3). */
export function ChangeOutcomeText({ outcome, detail }: { outcome: ChangeOutcome; detail?: ReactNode }) {
  return <StatusMark form={OUTCOME_FORMS[outcome]} label={CHANGE_OUTCOME_LABELS[outcome]} detail={detail} />;
}

/** Renders the server-computed retrospective approval state for an emergency change. */
export function EmergencyApprovalStatusText({
  status,
  detail,
}: {
  status: EmergencyApprovalStatus;
  detail?: ReactNode;
}) {
  if (status === "not_applicable") return null;
  return (
    <StatusMark
      form={EMERGENCY_FORMS[status]}
      label={EMERGENCY_APPROVAL_STATUS_LABELS[status]}
      detail={detail}
    />
  );
}
