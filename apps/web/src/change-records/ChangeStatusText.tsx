import { Trans, useTranslation } from "react-i18next";
import { translate } from "../i18n/securityOperations";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { LateFact } from "../ui/layout/RowFacts";
import { ItemLines } from "../ui/layout";
import { StatusMark, type StatusForm, type StatusTextSize } from "../ui/status/StatusMark";
import {
  CHANGE_OUTCOME_LABEL_KEYS,
  CHANGE_STATE_LABEL_KEYS,
  EMERGENCY_APPROVAL_STATUS_LABEL_KEYS,
} from "./constants";
import type { ChangeOutcome, ChangeRecord, ChangeState, EmergencyApprovalStatus } from "./types";

const STATE_FORMS: Record<ChangeState, Exclude<StatusForm, "badge">> = {
  draft: "plain",
  awaiting_approval: "progress",
  approved: "done",
  implemented: "done",
  implemented_without_approval: "attention",
  closed: "plain",
  not_carried_out: "plain",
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
  const { t } = useTranslation("security-operations");
  const form = STATE_FORMS[state];
  const label = t(CHANGE_STATE_LABEL_KEYS[state]);
  const stateMark = form === "plain"
    ? <StatusMark form="plain" label={label} detail={detail} />
    : <StatusMark form={form} label={label} detail={detail} />;
  if (!implementedWithoutApproval || state === "implemented_without_approval") {
    return stateMark;
  }
  return (
    <ItemLines>
      {stateMark}
      <StatusMark form="attention" size="supporting" label={t(CHANGE_STATE_LABEL_KEYS.implemented_without_approval)} />
    </ItemLines>
  );
}

/** Renders a change implementation outcome without badges (DESIGN.md 2.3). */
export function ChangeOutcomeText({ outcome, detail }: { outcome: ChangeOutcome; detail?: ReactNode }) {
  const { t } = useTranslation("security-operations");
  return <StatusMark form={OUTCOME_FORMS[outcome]} label={t(CHANGE_OUTCOME_LABEL_KEYS[outcome])} detail={detail} />;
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
  const { t } = useTranslation("security-operations");
  if (status === "not_applicable") return null;
  const resolvedDetail = detail !== undefined
    ? detail
    : status === "pending" && dueAt === null
      ? t("changes.noDueTime")
      : undefined;
  return (
    <StatusMark
      form={EMERGENCY_FORMS[status]}
      label={t(EMERGENCY_APPROVAL_STATUS_LABEL_KEYS[status])}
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
 * The follow-up review's clock, beside an awaiting emergency change's status: when the review is due, in red
 * once the server says it is overdue. A review with no due time says so; an overdue one with none needs no more than its
 * status.
 */
function reviewClock(record: ChangeRecord): ReactNode {
  const dueAt = record.emergencyApprovalDueAt;
  if (record.emergencyApprovalStatus === "overdue") {
    return dueAt ? <LateFact><Trans ns="security-operations" i18nKey="changes.wasDue" components={{ date: <DateText value={dueAt} withTime /> }} /></LateFact> : null;
  }
  if (record.emergencyApprovalStatus === "pending") {
    return dueAt ? <Trans ns="security-operations" i18nKey="changes.due" components={{ date: <DateText value={dueAt} withTime /> }} /> : translate("changes.noDueTime");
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
  const { t } = useTranslation("security-operations");
  if (awaitsEmergencyReview(record)) {
    return <EmergencyApprovalStatusText status={record.emergencyApprovalStatus} detail={reviewClock(record)} />;
  }
  if (record.implementedWithoutApproval && record.state !== "implemented_without_approval") {
    return (
      <StatusMark
        form="attention"
        label={t(CHANGE_STATE_LABEL_KEYS[record.state])}
        detail={<Text as="span" color="primary">{t("changes.withoutApproval")}</Text>}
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
  // A register row names the day only; the time and its zone are on the change's peek and page.
  if (record.actualAt) return <Trans ns="security-operations" i18nKey="changes.actual" components={{ date: <DateText value={record.actualAt} /> }} />;
  if (record.plannedAt) return <Trans ns="security-operations" i18nKey="changes.planned" components={{ date: <DateText value={record.plannedAt} /> }} />;
  return <Trans ns="security-operations" i18nKey="changes.recorded" components={{ date: <DateText value={record.createdAt} /> }} />;
}
