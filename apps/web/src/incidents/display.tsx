import { Trans } from "react-i18next";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/incidents-actions-registers";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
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
 * Incident lifecycle mark using the shared status kit (DESIGN.md §2.1, §2.3).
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
 * Severity uses plain text for Low/Medium/High and an attention status mark for Critical (DESIGN.md §2.3).
 */
export function IncidentSeverityText({
  severity,
  settings,
  type,
}: {
  severity: IncidentSeverity;
  settings?: IncidentSettings;
  /** `"supporting"` keeps the text at the size of a muted metadata line it sits in. */
  type?: "supporting";
}) {
  const label = severityLabel(severity, settings);
  if (severity === "critical") return <StatusMark form="attention" label={label} />;
  return <Text type={type} color={severity === "low" ? "secondary" : "primary"}>{label}</Text>;
}

/**
 * Severity as one fact of a register row's muted meta line: Critical keeps its attention mark, so a critical incident
 * reads at a glance and is the one badge on its row; High reads in primary ink, Medium and Low stay muted.
 */
export function IncidentSeverityFact({ severity, settings }: { severity: IncidentSeverity; settings?: IncidentSettings }) {
  const label = severityLabel(severity, settings);
  if (severity === "critical") return <StatusMark form="attention" label={label} />;
  if (severity === "high") return <Text type="supporting" color="primary">{label}</Text>;
  return <>{label}</>;
}

/**
 * The server-computed 72-hour notification clock in a register row's date slot, in words ranked by ink instead of a
 * second status mark: a missed deadline, a late notification and a deadline that is near read in primary ink; the rest
 * stays muted. Never recomputes lateness on the client (DESIGN.md pattern 8).
 */
export function BreachClockFact({
  breach,
}: {
  breach: Pick<IncidentBreachSummary, "clockState" | "notificationDeadlineAt" | "authorityNotifiedAt">;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const { clockState, notificationDeadlineAt: deadlineAt, authorityNotifiedAt: notifiedAt } = breach;
  const urgent = (text: ReactNode) => <Text type="supporting" color="primary">{text}</Text>;
  switch (clockState) {
    case "past_deadline":
      return urgent(deadlineAt ? <><Trans ns="incidents-actions-registers" i18nKey="notificationWasDue" components={{ date: <DateText value={deadlineAt} withTime /> }} /></> : t("notificationPastDeadline"));
    case "notified_late":
      return urgent(notifiedAt ? <><Trans ns="incidents-actions-registers" i18nKey="notifiedLateOn" components={{ date: <DateText value={notifiedAt} withTime /> }} /></> : t("notifiedLate"));
    case "due_soon":
      return urgent(deadlineAt ? <><Trans ns="incidents-actions-registers" i18nKey="notificationDue" components={{ date: <DateText value={deadlineAt} withTime /> }} /></> : t("notificationDueSoon"));
    case "pending":
      return deadlineAt ? <><Trans ns="incidents-actions-registers" i18nKey="notificationDue" components={{ date: <DateText value={deadlineAt} withTime /> }} /></> : <>{t("notificationClockRunning")}</>;
    case "notified_on_time":
      return notifiedAt ? <><Trans ns="incidents-actions-registers" i18nKey="notifiedOn" components={{ date: <DateText value={notifiedAt} withTime /> }} /></> : <>{t("notifiedOnTime")}</>;
    case "not_required":
      return <>{t("notificationNotRequired")}</>;
    case "unstarted":
      return <>{t("awarenessTimeNotSet")}</>;
  }
}

/**
 * Renders the server-computed GDPR 72-hour notification clock state with exact UTC timestamps.
 * Never recomputes lateness or deadline state on the client (DESIGN.md pattern 8).
 */
export function BreachClockText({
  breach,
  fallbackText = translate("notABreach"),
}: {
  breach: Pick<
    IncidentBreachSummary | BreachAssessment,
    "clockState" | "notificationDeadlineAt" | "authorityNotifiedAt" | "isLate"
  > | null;
  fallbackText?: string;
}) {
  if (!breach) return <Text color="secondary">{fallbackText}</Text>;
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
  const { t } = useTranslation("incidents-actions-registers");
  switch (state) {
    case "past_deadline":
      return (
        <StatusMark
          form="attention"
          label={t("pastDeadline")}
          detail={deadlineAt ? <DateText value={deadlineAt} withTime /> : undefined}
        />
      );
    case "notified_late":
      return (
        <StatusMark
          form="attention"
          label={t("notifiedLate")}
          detail={notifiedAt ? <DateText value={notifiedAt} withTime /> : undefined}
        />
      );
    case "notified_on_time":
      return (
        <StatusMark
          form="done"
          label={t("notifiedOnTime")}
          detail={notifiedAt ? <DateText value={notifiedAt} withTime /> : undefined}
        />
      );
    case "due_soon":
      return (
        <StatusMark
          form="plain"
          icon="clock"
          label={t("dueSoon")}
          detail={deadlineAt ? <DateText value={deadlineAt} withTime /> : undefined}
        />
      );
    case "pending":
      return deadlineAt ? (
        <StatusMark
          form="plain"
          appearance="plain"
          icon="clock"
          label={<><Trans ns="incidents-actions-registers" i18nKey="due2" components={{ date: <DateText value={deadlineAt} withTime /> }} /></>}
        />
      ) : (
        <StatusMark form="progress" label={t("clockRunning")} />
      );
    case "not_required":
      return <StatusMark form="plain" label={t("notRequired")} />;
    case "unstarted":
      return <StatusMark form="plain" appearance="plain" icon="clock" label={t("awarenessTimeNotSet")} />;
  }
}

export function NotificationDecisionText({ decision }: { decision: NotificationDecision }) {
  switch (decision) {
    case "pending":
      return <StatusMark form="progress" label={NOTIFICATION_DECISION_LABELS.pending} />;
    case "notify":
      return <StatusMark form="attention" label={NOTIFICATION_DECISION_LABELS.notify} />;
    case "not_required":
      return <StatusMark form="plain" label={NOTIFICATION_DECISION_LABELS.not_required} />;
  }
}
