import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import { DateText } from "../ui/DateText";
import { LateFact } from "../ui/layout/RowFacts";
import { DueText, type TimeState } from "../ui/status/DueText";
import { formOf, StatusMark, type StatusForm } from "../ui/status/StatusMark";
import type {
  DataSubjectRequestSummary,
  DsrArt19Status,
  DsrOutcome,
  DsrQueueState,
  DsrSystemExecutionStatus,
  DsrVerificationStatus,
} from "./types";

type MarkEntry = {
  label: string;
  form: Exclude<StatusForm, "badge">;
  /** A plain time state keeps its clock. */
  icon?: "clock";
};

/**
 * The marks rise with the statutory clock: a request on track is a quiet time state with its clock, one due soon
 * asks for attention, and one past its deadline is the strongest mark. A request closed late is a past fact nobody
 * can act on, so it is a plain closed state that keeps the word "late".
 */
const QUEUE_STATE_MARKS: Record<DsrQueueState, MarkEntry> = {
  on_track: { form: "plain", get label() { return translate("dsr.onTrack"); }, icon: "clock" },
  due_soon: { form: "attention", get label() { return translate("dsr.dueSoon"); } },
  overdue: { form: "failure", get label() { return translate("dsr.overdue"); } },
  closed_on_time: { form: "done", get label() { return translate("dsr.closedOnTime"); } },
  closed_late: { form: "plain", get label() { return translate("dsr.closedLate"); } },
};

const VERIFICATION_MARKS: Record<DsrVerificationStatus, MarkEntry> = {
  not_needed: { form: "plain", get label() { return translate("dsr.notNeeded"); } },
  pending: { form: "plain", get label() { return translate("dsr.pending"); } },
  requested: { form: "plain", get label() { return translate("dsr.requested"); } },
  verified: { form: "done", get label() { return translate("dsr.verified"); } },
  unable_to_verify: { form: "attention", get label() { return translate("dsr.unableToVerify"); } },
};

const OUTCOME_MARKS: Record<DsrOutcome, MarkEntry> = {
  fulfilled: { form: "done", get label() { return translate("dsr.fulfilled"); } },
  partially_fulfilled: { form: "plain", get label() { return translate("dsr.partiallyFulfilled"); } },
  refused: { form: "plain", get label() { return translate("dsr.refused"); } },
  withdrawn: { form: "plain", get label() { return translate("dsr.withdrawn"); } },
};

const ART19_MARKS: Record<DsrArt19Status, MarkEntry> = {
  not_applicable: { form: "plain", get label() { return translate("dsr.notApplicable"); } },
  pending: { form: "progress", get label() { return translate("dsr.pending"); } },
  sent: { form: "done", get label() { return translate("dsr.sent"); } },
  impossible_or_disproportionate: { form: "plain", get label() { return translate("dsr.impossible"); } },
};

const SYSTEM_EXECUTION_MARKS: Record<DsrSystemExecutionStatus, MarkEntry> = {
  pending: { form: "progress", get label() { return translate("dsr.pending"); } },
  completed: { form: "done", get label() { return translate("dsr.completed"); } },
  not_applicable: { form: "plain", get label() { return translate("dsr.notApplicable"); } },
};

function renderMark(entry: MarkEntry, detail?: ReactNode) {
  return entry.form === "plain"
    ? <StatusMark form="plain" icon={entry.icon} label={entry.label} detail={detail} />
    : <StatusMark form={entry.form} label={entry.label} detail={detail} />;
}

/**
 * Queue and timeliness state of a data subject request (DESIGN.md 2.1/2.2, Pattern 7).
 * Uses one status mark per fact and never renders a Badge (reserved for check results).
 */
export function DsrQueueStateText({
  state,
  clockPaused = false,
  detail,
}: {
  state: DsrQueueState;
  clockPaused?: boolean;
  detail?: ReactNode;
}) {
  const { t } = useTranslation("privacy");
  const entry = formOf<MarkEntry, MarkEntry>(QUEUE_STATE_MARKS, state, { form: "plain", label: t("dsr.unavailable") });
  const extra = detail ?? (clockPaused && state !== "closed_on_time" && state !== "closed_late" ? t("dsr.clockPaused") : undefined);
  return renderMark(entry, extra);
}

/**
 * Statutory deadline cell for a data subject request.
 * When `showTimeState` is false (e.g. beside a dedicated Status column), renders the date plainly without
 * duplicating the queue state mark (DESIGN.md 2.4 "One fact, one mark").
 */
export function DsrDeadlineText({
  request,
  showTimeState = false,
}: {
  request: Pick<
    DataSubjectRequestSummary,
    "effectiveDueOn" | "queueState" | "extensionApplied" | "extensionMonths" | "clockPaused" | "respondedOn" | "answeredLate"
  >;
  showTimeState?: boolean;
}) {
  const { t } = useTranslation("privacy");
  if (showTimeState) {
    const timeState: TimeState =
      request.queueState === "overdue"
        ? "overdue"
        : request.queueState === "due_soon"
          ? "due_soon"
          : "none";
    return <DueText date={request.effectiveDueOn} state={timeState} prefix={timeState === "none" ? t("dsr.due") : undefined} />;
  }
  const modifier = request.clockPaused
    ? t("dsr.paused")
    : request.extensionApplied
      ? t("dsr.monthsShort", { value: formatInlineCount(request.extensionMonths) })
      : null;
  return (
    <Text>
      <DateText value={request.effectiveDueOn} />
      {modifier && <Text type="supporting" color="secondary"> · {modifier}</Text>}
    </Text>
  );
}

/**
 * Identity verification state (DESIGN.md 2.1/2.2). On a closed request, identity that was never verified reads
 * `Not verified` as Attention: `Pending` would say the check is still to come.
 */
export function DsrVerificationText({
  status,
  closed = false,
  detail,
}: {
  status: DsrVerificationStatus;
  closed?: boolean;
  detail?: ReactNode;
}) {
  const { t } = useTranslation("privacy");
  const neverVerified = closed && (status === "pending" || status === "requested");
  const entry: MarkEntry = neverVerified
    ? { form: "attention", label: t("dsr.notVerified") }
    : formOf<MarkEntry, MarkEntry>(VERIFICATION_MARKS, status, { form: "plain", label: t("dsr.unavailable") });
  return renderMark(entry, detail);
}

/** Recorded response outcome (DESIGN.md 2.1/2.2). */
export function DsrOutcomeText({
  outcome,
  answeredLate = false,
  detail,
}: {
  outcome: DsrOutcome;
  answeredLate?: boolean;
  detail?: ReactNode;
}) {
  const { t } = useTranslation("privacy");
  const entry = formOf<MarkEntry, MarkEntry>(OUTCOME_MARKS, outcome, { form: "plain", label: t("dsr.unavailable") });
  const suffix = detail ?? (answeredLate ? t("dsr.answeredLate") : undefined);
  return renderMark(entry, suffix);
}

/** Article 19 downstream recipient notification status (DESIGN.md 2.1/2.2). */
export function DsrArt19Text({ status, detail }: { status: DsrArt19Status; detail?: ReactNode }) {
  const { t } = useTranslation("privacy");
  const entry = formOf<MarkEntry, MarkEntry>(ART19_MARKS, status, { form: "plain", label: t("dsr.unavailable") });
  return renderMark(entry, detail);
}

/** Per-system execution progress status inside a DSR record. */
export function DsrSystemExecutionText({ status, detail }: { status: DsrSystemExecutionStatus; detail?: ReactNode }) {
  const { t } = useTranslation("privacy");
  const entry = formOf<MarkEntry, MarkEntry>(SYSTEM_EXECUTION_MARKS, status, { form: "plain", label: t("dsr.unavailable") });
  return renderMark(entry, detail);
}

const VERIFICATION_FACTS: Partial<Record<DsrVerificationStatus, string>> = {
  get pending() { return translate("dsr.verificationPending"); },
  get requested() { return translate("dsr.verificationRequested"); },
  get unable_to_verify() { return translate("dsr.unableToVerify"); },
};

/**
 * Identity verification as a row fact in primary ink, only while it still blocks acceptance; a verified request or
 * one that needs no verification shows nothing. On a closed request, identity that was never verified reads
 * `Not verified`, as on the peek and the record, which keep `DsrVerificationText`.
 */
export function DsrVerificationFact({ status, closed = false }: { status: DsrVerificationStatus; closed?: boolean }) {
  const { t } = useTranslation("privacy");
  const neverVerified = closed && (status === "pending" || status === "requested");
  const label = neverVerified ? t("dsr.notVerified") : VERIFICATION_FACTS[status];
  return label ? <Text type="supporting" color="primary">{label}</Text> : null;
}

/**
 * The statutory deadline as a row's date fact, always shown: in the ink of a late date once it has passed, in primary
 * ink while the server's queue state says it is due soon (the workspace's due-soon window), muted otherwise.
 */
export function DsrDeadlineFact({
  request,
  inColumn = false,
}: {
  request: Pick<DataSubjectRequestSummary, "effectiveDueOn" | "queueState" | "extensionApplied">;
  /** The column already names the deadline, so a date that needs no other word stands alone. */
  inColumn?: boolean;
}) {
  const { t } = useTranslation("privacy");
  const open = request.queueState !== "closed_on_time" && request.queueState !== "closed_late";
  const key = request.queueState === "overdue"
    ? "dsr.wasDue"
    : open && request.extensionApplied
      ? "dsr.extendedTo"
      : "dsr.dueOn";
  const date = <DateText value={request.effectiveDueOn} />;
  const text = inColumn && key === "dsr.dueOn" ? date : <Trans t={t} i18nKey={key} components={{ date }} />;
  if (request.queueState === "overdue") return <LateFact>{text}</LateFact>;
  return request.queueState === "due_soon"
    ? <Text type="supporting" color="primary">{text}</Text>
    : text;
}
