import { translate } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { formatDate } from "../ui/format";
import { DateText } from "../ui/DateText";
import { PageFailure } from "../ui/layout";
import { DueText, TimeNoteText } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import { lifecycleEntry } from "../ui/status/LifecycleText";
import { dayBefore } from "./helpers";
import type { AuditEngagement, GoverningDateKind, PeriodState, RecordPeriod } from "./types";

type StatedEngagement = Pick<AuditEngagement, "state" | "accessStartsOn" | "revokedAt">;

const stateKeys = {
  draft: "draft", released: "released", access_scheduled: "released", in_review: "inReview",
  completed: "completed", access_ended: "accessEnded", reviewer_removed: "reviewerRemoved",
} as const;

/** The engagement's state as words, for labels that cannot hold a `<time>`. */
export function engagementStateText({ state, accessStartsOn, revokedAt }: StatedEngagement) {
  if (revokedAt && state === "completed") return translate("revoked");
  const label = translate(stateKeys[state]);
  return state === "access_scheduled" && accessStartsOn ? translate("labelAccessFromAccessStartsOn", { label, accessStartsOn: formatDate(accessStartsOn) }) : label;
}

/**
 * Where the engagement stands for its audit team, as the server judged it. A released engagement
 * whose access has not started yet says when it starts. A revoked engagement never reads Completed.
 */
export function EngagementLifecycleState({ engagement }: { engagement: StatedEngagement }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const revoked = engagement.revokedAt && engagement.state === "completed";
  const entry = revoked ? lifecycleEntry("record", "revoked") : lifecycleEntry("engagement", engagement.state);
  const label = auditT(revoked ? "revoked" : stateKeys[engagement.state]);
  const scheduled = engagement.state === "access_scheduled" && engagement.accessStartsOn;
  const detail = scheduled ? <>{auditT("accessFrom")} <DateText value={scheduled} /></> : undefined;
  return entry.form === "plain"
    ? <StatusMark form="plain" label={label} icon={entry.icon} detail={detail} />
    : <StatusMark form={entry.form} label={label} detail={detail} />;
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
  const { t: auditT } = useTranslation("audit-engagements");
  if (asOfOn) return <DueText date={asOfOn} state="none" prefix={auditT("asOf")} />;
  if (state === "ended") return <DueText date={dayBefore(periodUntil)} state="period_ended" />;
  if (state === "not_started") return <TimeNoteText note="period_not_started" />;
  return null;
}

function governingDateLabels(): Record<GoverningDateKind, string> {
  return {
    pull_request_merged: translate("merged"),
    checked: translate("checked"),
    assessed: translate("assessed"),
    evidence_dated: translate("evidenceDated"),
    observed: translate("observed"),
    in_force: translate("inForceFrom"),
  };
}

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
      prefix={governingDateLabels()[answer.governingDateKind]}
    />
  );
}

/** Marks a row the server refused when the engagement was submitted. */
export function RefusedMarker() {
  return <TimeNoteText note="refused_on_submit" />;
}

/** Shared failure state of the period check. The answers already received stay on screen. */
export function PeriodCheckFailure({ onRetry }: { onRetry: () => void }) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <PageFailure
      kind="load"
      title={auditT("thePeriodCheckCouldNotBeCompleted")}
      description={auditT("answersAlreadyReceivedAreKeptRecordsWithoutAnAnswer")}
      onRetry={onRetry}
    />
  );
}
