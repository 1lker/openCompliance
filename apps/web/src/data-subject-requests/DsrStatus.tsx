import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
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
  on_track: { form: "plain", label: "On track", icon: "clock" },
  due_soon: { form: "attention", label: "Due soon" },
  overdue: { form: "failure", label: "Overdue" },
  closed_on_time: { form: "done", label: "Closed on time" },
  closed_late: { form: "plain", label: "Closed late" },
};

const VERIFICATION_MARKS: Record<DsrVerificationStatus, MarkEntry> = {
  not_needed: { form: "plain", label: "Not needed" },
  pending: { form: "plain", label: "Pending" },
  requested: { form: "plain", label: "Requested" },
  verified: { form: "done", label: "Verified" },
  unable_to_verify: { form: "attention", label: "Unable to verify" },
};

const OUTCOME_MARKS: Record<DsrOutcome, MarkEntry> = {
  fulfilled: { form: "done", label: "Fulfilled" },
  partially_fulfilled: { form: "plain", label: "Partially fulfilled" },
  refused: { form: "plain", label: "Refused" },
  withdrawn: { form: "plain", label: "Withdrawn" },
};

const ART19_MARKS: Record<DsrArt19Status, MarkEntry> = {
  not_applicable: { form: "plain", label: "Not applicable" },
  pending: { form: "progress", label: "Pending" },
  sent: { form: "done", label: "Sent" },
  impossible_or_disproportionate: { form: "plain", label: "Impossible or disproportionate" },
};

const SYSTEM_EXECUTION_MARKS: Record<DsrSystemExecutionStatus, MarkEntry> = {
  pending: { form: "progress", label: "Pending" },
  completed: { form: "done", label: "Completed" },
  not_applicable: { form: "plain", label: "Not applicable" },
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
  const entry = formOf<MarkEntry, MarkEntry>(QUEUE_STATE_MARKS, state, { form: "plain", label: "Not available" });
  const extra = detail ?? (clockPaused && state !== "closed_on_time" && state !== "closed_late" ? "Clock paused" : undefined);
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
  if (showTimeState) {
    const timeState: TimeState =
      request.queueState === "overdue"
        ? "overdue"
        : request.queueState === "due_soon"
          ? "due_soon"
          : "none";
    return <DueText date={request.effectiveDueOn} state={timeState} prefix={timeState === "none" ? "Due" : undefined} />;
  }
  const modifier = request.clockPaused
    ? "Paused"
    : request.extensionApplied
      ? `+${request.extensionMonths} mo`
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
  const neverVerified = closed && (status === "pending" || status === "requested");
  const entry: MarkEntry = neverVerified
    ? { form: "attention", label: "Not verified" }
    : formOf<MarkEntry, MarkEntry>(VERIFICATION_MARKS, status, { form: "plain", label: "Not available" });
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
  const entry = formOf<MarkEntry, MarkEntry>(OUTCOME_MARKS, outcome, { form: "plain", label: "Not available" });
  const suffix = detail ?? (answeredLate ? "Answered late" : undefined);
  return renderMark(entry, suffix);
}

/** Article 19 downstream recipient notification status (DESIGN.md 2.1/2.2). */
export function DsrArt19Text({ status, detail }: { status: DsrArt19Status; detail?: ReactNode }) {
  const entry = formOf<MarkEntry, MarkEntry>(ART19_MARKS, status, { form: "plain", label: "Not available" });
  return renderMark(entry, detail);
}

/** Per-system execution progress status inside a DSR record. */
export function DsrSystemExecutionText({ status, detail }: { status: DsrSystemExecutionStatus; detail?: ReactNode }) {
  const entry = formOf<MarkEntry, MarkEntry>(SYSTEM_EXECUTION_MARKS, status, { form: "plain", label: "Not available" });
  return renderMark(entry, detail);
}

const VERIFICATION_FACTS: Partial<Record<DsrVerificationStatus, string>> = {
  pending: "Verification pending",
  requested: "Verification requested",
  unable_to_verify: "Unable to verify",
};

/**
 * Identity verification as a row fact in primary ink, only while it still blocks acceptance; a verified request or
 * one that needs no verification shows nothing. On a closed request, identity that was never verified reads
 * `Not verified`, as on the peek and the record, which keep `DsrVerificationText`.
 */
export function DsrVerificationFact({ status, closed = false }: { status: DsrVerificationStatus; closed?: boolean }) {
  const neverVerified = closed && (status === "pending" || status === "requested");
  const label = neverVerified ? "Not verified" : VERIFICATION_FACTS[status];
  return label ? <Text type="supporting" color="primary">{label}</Text> : null;
}

/**
 * The statutory deadline as a row's date fact, always shown: in primary ink only while the server's queue state says
 * the request is due soon (the workspace's due-soon window) or overdue, muted otherwise, as `ReviewFact` does.
 */
export function DsrDeadlineFact({
  request,
}: {
  request: Pick<DataSubjectRequestSummary, "effectiveDueOn" | "queueState" | "extensionApplied">;
}) {
  const date = <DateText value={request.effectiveDueOn} />;
  const open = request.queueState !== "closed_on_time" && request.queueState !== "closed_late";
  const text = request.queueState === "overdue"
    ? <>Was due {date}</>
    : open && request.extensionApplied
      ? <>Extended to {date}</>
      : <>Due {date}</>;
  return request.queueState === "overdue" || request.queueState === "due_soon"
    ? <Text type="supporting" color="primary">{text}</Text>
    : text;
}
