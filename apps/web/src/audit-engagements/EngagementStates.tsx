import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import type { OcIconName } from "../ui/icons";
import "../ui/icons";
import { formatDate } from "../ui/format";
import type { AuditEngagement, EngagementState, GoverningDateKind, PeriodState, RecordPeriod } from "./types";

type StateTone = "neutral" | "warning";

/** A lifecycle or attention state: an icon and its words, never a pill. */
export function StateText({
  icon,
  tone = "neutral",
  children,
}: {
  icon: IconName | OcIconName;
  tone?: StateTone;
  children: ReactNode;
}) {
  return (
    <HStack gap={1} vAlign="center">
      <Icon icon={icon} size="sm" color={tone === "warning" ? "warning" : "secondary"} />
      <Text as="span" type="supporting" color={tone === "warning" ? "primary" : "secondary"}>
        {children}
      </Text>
    </HStack>
  );
}

export const ENGAGEMENT_STATE_FORMS: Record<EngagementState, { icon: OcIconName; label: string }> = {
  draft: { icon: "oc:draft", label: "Draft" },
  access_scheduled: { icon: "oc:released", label: "Released" },
  released: { icon: "oc:released", label: "Released" },
  in_review: { icon: "oc:inReview", label: "In review" },
  completed: { icon: "oc:completed", label: "Completed" },
  access_ended: { icon: "oc:ended", label: "Access ended" },
  reviewer_removed: { icon: "oc:reviewerRemoved", label: "Reviewer removed" },
};

type StatedEngagement = Pick<AuditEngagement, "state" | "accessStartsOn">;

/** The engagement's state as words, for labels that cannot hold a `<time>`. */
export function engagementStateText({ state, accessStartsOn }: StatedEngagement) {
  const { label } = ENGAGEMENT_STATE_FORMS[state];
  return state === "access_scheduled" && accessStartsOn ? `${label} · access from ${formatDate(accessStartsOn)}` : label;
}

/**
 * Where the engagement stands for its audit team, as the server judged it. Neutral icon and text; a released
 * engagement whose access has not started yet says when it starts.
 */
export function EngagementLifecycleState({ engagement }: { engagement: StatedEngagement }) {
  const { icon, label } = ENGAGEMENT_STATE_FORMS[engagement.state];
  return (
    <StateText icon={icon}>
      {label}
      {engagement.state === "access_scheduled" && engagement.accessStartsOn && (
        <> · access from <DateText value={engagement.accessStartsOn} /></>
      )}
    </StateText>
  );
}

const PERIOD_STATES: Record<PeriodState, { icon: IconName; label: string }> = {
  not_started: { icon: "calendar", label: "Period not started" },
  in_progress: { icon: "clock", label: "Period in progress" },
  ended: { icon: "info", label: "Period ended" },
};

/** Where the engagement's period stands, as the server judged it on its own UTC date. */
export function EngagementPeriodState({ state }: { state: PeriodState }) {
  const { icon, label } = PERIOD_STATES[state];
  return <StateText icon={icon}>{label}</StateText>;
}

const GOVERNING_DATE_LABELS: Record<GoverningDateKind, string> = {
  pull_request_merged: "Merged",
  checked: "Checked",
  assessed: "Assessed",
  evidence_dated: "Evidence dated",
  observed: "Observed",
};

/**
 * The server's period answer for one record: what date governs it and whether that date is inside.
 * Without an answer the row says whether it is still being checked or the check failed.
 */
export function PeriodAnswerText({ answer, failed = false }: { answer?: RecordPeriod; failed?: boolean }) {
  if (!answer) {
    return failed
      ? <StateText icon="warning" tone="warning">Period check failed</StateText>
      : <Text as="span" type="supporting" color="secondary" role="status">Checking period</Text>;
  }
  if (answer.status === "unavailable" || !answer.governingDate || !answer.governingDateKind) {
    return <StateText icon="warning" tone="warning">Unavailable</StateText>;
  }
  const inside = answer.status === "in_period";
  return (
    <StateText icon={inside ? "check" : "warning"} tone={inside ? "neutral" : "warning"}>
      {GOVERNING_DATE_LABELS[answer.governingDateKind]}{" "}
      <DateText value={answer.governingDate} />
      {inside ? " · in period" : " · outside period"}
    </StateText>
  );
}

/** Marks a row the server refused when the engagement was submitted. */
export function RefusedMarker() {
  return <StateText icon="warning" tone="warning">Refused on submit</StateText>;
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
