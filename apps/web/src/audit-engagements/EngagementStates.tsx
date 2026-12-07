import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { formatDate } from "../ui/format";
import { DateText } from "../ui/DateText";
import { DueText, TimeNoteText } from "../ui/status/DueText";
import { lifecycleEntry, LifecycleText } from "../ui/status/LifecycleText";
import type { AuditEngagement, GoverningDateKind, PeriodState, RecordPeriod } from "./types";

type StatedEngagement = Pick<AuditEngagement, "state" | "accessStartsOn" | "revokedAt">;

/** The engagement's state as words, for labels that cannot hold a `<time>`. */
export function engagementStateText({ state, accessStartsOn, revokedAt }: StatedEngagement) {
  if (revokedAt && state === "completed") return lifecycleEntry("record", "revoked").label;
  const { label } = lifecycleEntry("engagement", state);
  return state === "access_scheduled" && accessStartsOn ? `${label} · access from ${formatDate(accessStartsOn)}` : label;
}

/**
 * Where the engagement stands for its audit team, as the server judged it. A released engagement
 * whose access has not started yet says when it starts. A revoked engagement never reads Completed.
 */
export function EngagementLifecycleState({ engagement }: { engagement: StatedEngagement }) {
  if (engagement.revokedAt && engagement.state === "completed") {
    return <LifecycleText kind="record" state="revoked" />;
  }
  const scheduled = engagement.state === "access_scheduled" && engagement.accessStartsOn;
  return (
    <LifecycleText
      kind="engagement"
      state={engagement.state}
      detail={scheduled ? <>access from <DateText value={scheduled} /></> : undefined}
    />
  );
}

/**
 * Where the engagement's period stands, as the server judged it on its own UTC date. A period
 * under way adds nothing to its dates; an ended one says when it ended. A point-in-time
 * engagement has a date, not a period, and states it.
 */
export function EngagementPeriodState({ state, periodUntil, asOfOn }: {
  state: PeriodState;
  periodUntil: string;
  asOfOn?: string;
}) {
  if (asOfOn) return <DueText date={asOfOn} state="none" prefix="As of" />;
  if (state === "ended") return <DueText date={periodUntil} state="period_ended" />;
  if (state === "not_started") return <TimeNoteText note="period_not_started" />;
  return null;
}

const GOVERNING_DATE_LABELS: Record<GoverningDateKind, string> = {
  pull_request_merged: "Merged",
  checked: "Checked",
  assessed: "Assessed",
  evidence_dated: "Evidence dated",
  observed: "Observed",
  in_force: "In force from",
};

/**
 * The server's period answer for one record: what date governs it and whether that date is inside.
 * Without an answer the row says whether it is still being checked or the check failed.
 */
export function PeriodAnswerText({ answer, failed = false }: { answer?: RecordPeriod; failed?: boolean }) {
  if (!answer) {
    return failed
      ? <TimeNoteText note="period_check_failed" />
      : <TimeNoteText note="checking_period" />;
  }
  if (answer.status === "unavailable" || !answer.governingDate || !answer.governingDateKind) {
    return <TimeNoteText note="period_unavailable" />;
  }
  return (
    <DueText
      date={answer.governingDate}
      state={answer.status === "in_period" ? "in_period" : "outside_period"}
      prefix={GOVERNING_DATE_LABELS[answer.governingDateKind]}
    />
  );
}

/** Marks a row the server refused when the engagement was submitted. */
export function RefusedMarker() {
  return <TimeNoteText note="refused_on_submit" />;
}

/** Why a record cannot be reviewed or pinned yet, for the button that is disabled because of it. */
export function reviewBlockedReason(answer: RecordPeriod | undefined, failed: boolean): string | undefined {
  if (answer?.status === "in_period") return undefined;
  if (!answer) {
    return failed
      ? "The period check failed. Retry it to review this record."
      : "Available once the period check finishes.";
  }
  return answer.status === "outside_period"
    ? "This record is outside the engagement period."
    : "This record is unavailable.";
}

/** Shared failure state of the period check. The answers already received stay on screen. */
export function PeriodCheckFailure({ onRetry }: { onRetry: () => void }) {
  return (
    <Banner
      status="error"
      role="alert"
      title="The period check could not be completed"
      description="Answers already received are kept. Records without an answer cannot be reviewed until the check succeeds."
      endContent={<Button label="Retry" onClick={onRetry} />}
    />
  );
}
