import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { DueText, type TimeState } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import {
  AUDIT_STATUS_LABELS,
  FINDING_GRADE_LABELS,
  NONCONFORMITY_STATUS_LABELS,
  REVIEW_INPUT_STATUS_LABELS,
  REVIEW_STATUS_LABELS,
} from "./constants";
import type {
  CadenceSchedule,
  EffectivenessOutcome,
  FindingGrade,
  InternalAuditStatus,
  ManagementReviewActionStatus,
  ManagementReviewInputStatus,
  ManagementReviewStatus,
  NonconformityStatus,
} from "./types";

/** Quiet status vocabulary (DESIGN.md 2.1–2.3): zero badges, one status family per fact. */

export function AuditStatusText({ status }: { status: InternalAuditStatus }) {
  const form = status === "completed" ? "done" : status === "in_progress" ? "progress" : "plain";
  return <StatusMark form={form} label={AUDIT_STATUS_LABELS[status]} />;
}

export function FindingGradeText({ grade }: { grade: FindingGrade }) {
  const form = grade === "major_nonconformity" || grade === "minor_nonconformity"
    ? "attention"
    : grade === "observation"
      ? "progress"
      : "plain";
  return <StatusMark form={form} label={FINDING_GRADE_LABELS[grade]} />;
}

export function ReviewStatusText({ status }: { status: ManagementReviewStatus }) {
  return <StatusMark form={status === "completed" ? "done" : "plain"} label={REVIEW_STATUS_LABELS[status]} />;
}

export function ReviewInputStatusText({ status }: { status: ManagementReviewInputStatus }) {
  const form = status === "addressed" ? "done" : "plain";
  return <StatusMark form={form} label={REVIEW_INPUT_STATUS_LABELS[status]} />;
}

export function ReviewActionStatusText({ status }: { status: ManagementReviewActionStatus }) {
  return (
    <StatusMark
      form={status === "completed" ? "done" : "progress"}
      label={status === "completed" ? "Completed" : "Open"}
    />
  );
}

export function NonconformityStatusText({ status }: { status: NonconformityStatus }) {
  const form = status === "closed" ? "done" : "progress";
  return <StatusMark form={form} label={NONCONFORMITY_STATUS_LABELS[status]} />;
}

export function EffectivenessOutcomeText({ outcome }: { outcome: EffectivenessOutcome }) {
  const { t } = useTranslation("incidents-actions-registers");
  return (
    <StatusMark
      form={outcome === "effective" ? "done" : "attention"}
      label={outcome === "effective" ? t("effective") : t("notEffective")}
    />
  );
}

export function CadenceDueText({ schedule, asOf }: { schedule: CadenceSchedule; asOf?: string }) {
  if (!schedule.nextDueOn) {
    return <Text color="secondary">Not set</Text>;
  }
  const timeState: TimeState = schedule.state === "overdue"
    ? "overdue"
    : schedule.state === "due_soon"
      ? "due_soon"
      : "none";
  return <DueText date={schedule.nextDueOn} state={timeState} prefix="Due" asOf={asOf} noDateText="Not set" />;
}

export function CadenceIntervalText({ intervalMonths }: { intervalMonths: number | null }) {
  if (intervalMonths === null) return <Text color="secondary">Not set</Text>;
  return <Text>{intervalMonths === 1 ? "Every month" : `Every ${intervalMonths} months`}</Text>;
}
