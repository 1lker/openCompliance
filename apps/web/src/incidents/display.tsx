import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import {
  INCIDENT_STATE_LABELS,
  NOTIFICATION_DECISION_LABELS,
  severityLabel,
} from "./constants";
import type {
  BreachAssessment,
  BreachClockState,
  IncidentBreachSummary,
  IncidentSettings,
  IncidentSeverity,
  IncidentState,
  NotificationDecision,
} from "./types";

export {
  activityKindLabel,
  ART34_EXEMPTION_LABELS,
  BREACH_CIA_LABELS,
  BREACH_RISK_LABELS,
  CSF_FUNCTION_LABELS,
  DEFAULT_ART33_CHECKLIST,
  DEFAULT_ART34_CHECKLIST,
  DEFAULT_SEVERITY_TIERS,
  INCIDENT_KIND_LABELS,
  INCIDENT_SEVERITY_LABELS,
  INCIDENT_STATE_LABELS,
  NOTIFICATION_DECISION_LABELS,
  PROCESSING_ROLE_LABELS,
  severityLabel,
  TIMELINE_KIND_LABELS,
} from "./constants";

/**
 * Incident lifecycle mark using the shared status kit (no Badge, per DESIGN.md 2.3).
 * Uses `LifecycleText` for states already present in `src/ui/status/LifecycleText.tsx` and
 * `StatusMark` for incident-specific in-progress states (`investigating`, `contained`).
 */
export function IncidentStateText({ state }: { state: IncidentState }) {
  switch (state) {
    case "open":
      return <LifecycleText kind="remediation" state="open" />;
    case "investigating":
      return <StatusMark form="progress" label={INCIDENT_STATE_LABELS.investigating} />;
    case "contained":
      return <StatusMark form="progress" label={INCIDENT_STATE_LABELS.contained} />;
    case "resolved":
      return <LifecycleText kind="follow_up" state="resolved" />;
    case "closed":
      return <LifecycleText kind="remediation" state="closed" />;
  }
}

/**
 * Severity uses plain text or an attention mark for Critical, never a Badge (DESIGN.md 2.3).
 */
export function IncidentSeverityText({ severity, settings }: { severity: IncidentSeverity; settings?: IncidentSettings }) {
  const label = severityLabel(severity, settings);
  if (severity === "critical") return <StatusMark form="attention" label={label} />;
  return <Text type="body" color={severity === "low" ? "secondary" : "primary"}>{label}</Text>;
}

/**
 * Renders the server-computed GDPR 72-hour notification clock state with exact UTC timestamps.
 * Never recomputes lateness or deadline state on the client (DESIGN.md pattern 8).
 */
export function BreachClockText({
  breach,
  fallbackText = "Not a breach",
}: {
  breach: Pick<
    IncidentBreachSummary | BreachAssessment,
    "clockState" | "notificationDeadlineAt" | "authorityNotifiedAt" | "isLate"
  > | null;
  fallbackText?: string;
}) {
  if (!breach) return <Text type="body" color="secondary">{fallbackText}</Text>;
  const { clockState, notificationDeadlineAt, authorityNotifiedAt } = breach;
  return <BreachClockStateMark state={clockState} deadlineAt={notificationDeadlineAt} notifiedAt={authorityNotifiedAt} />;
}

export function BreachClockStateMark({
  state,
  deadlineAt,
  notifiedAt,
}: {
  state: BreachClockState;
  deadlineAt: string | null;
  notifiedAt: string | null;
}) {
  switch (state) {
    case "past_deadline":
      return (
        <StatusMark
          form="attention"
          label={deadlineAt ? <>Past deadline · <DateText value={deadlineAt} withTime /></> : "Past deadline"}
        />
      );
    case "notified_late":
      return (
        <StatusMark
          form="attention"
          label={notifiedAt ? <>Notified late · <DateText value={notifiedAt} withTime /></> : "Notified late"}
        />
      );
    case "notified_on_time":
      return (
        <StatusMark
          form="done"
          label={notifiedAt ? <>Notified on time · <DateText value={notifiedAt} withTime /></> : "Notified on time"}
        />
      );
    case "due_soon":
      return (
        <StatusMark
          form="plain"
          icon="clock"
          label={deadlineAt ? <>Due soon · <DateText value={deadlineAt} withTime /></> : "Due soon"}
        />
      );
    case "pending":
      return (
        <StatusMark
          form="plain"
          icon="clock"
          label={deadlineAt ? <>Due <DateText value={deadlineAt} withTime /></> : "Clock running"}
        />
      );
    case "not_required":
      return <StatusMark form="plain" label="Not required" />;
    case "unstarted":
      return <StatusMark form="plain" icon="clock" label="Awareness time not recorded" />;
  }
}

export function NotificationDecisionText({ decision }: { decision: NotificationDecision }) {
  switch (decision) {
    case "pending":
      return <StatusMark form="progress" label={NOTIFICATION_DECISION_LABELS.pending} />;
    case "notify":
      return <StatusMark form="attention" label={NOTIFICATION_DECISION_LABELS.notify} />;
    case "not_required":
      return <StatusMark form="done" label={NOTIFICATION_DECISION_LABELS.not_required} />;
  }
}
