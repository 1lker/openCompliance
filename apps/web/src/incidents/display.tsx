import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import type {
  Art34ExemptionBasis,
  BreachAssessment,
  BreachCiaType,
  BreachClockState,
  BreachProcessingRole,
  BreachRiskLevel,
  ChecklistItemDefinition,
  CsfFunction,
  IncidentBreachSummary,
  IncidentKind,
  IncidentSettings,
  IncidentSeverity,
  IncidentState,
  NotificationDecision,
  SeverityTierSetting,
  TimelineEntryKind,
} from "./types";

export const INCIDENT_KIND_LABELS: Record<IncidentKind, string> = {
  security: "Security incident",
  personal_data_breach: "Personal data breach",
  both: "Security & personal data breach",
};

export const INCIDENT_STATE_LABELS: Record<IncidentState, string> = {
  open: "Open",
  investigating: "Investigating",
  contained: "Contained",
  resolved: "Resolved",
  closed: "Closed",
};

export const INCIDENT_SEVERITY_LABELS: Record<IncidentSeverity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low / Security Event",
};

export const CSF_FUNCTION_LABELS: Record<CsfFunction, string> = {
  govern: "Govern",
  identify: "Identify",
  protect: "Protect",
  detect: "Detect",
  respond: "Respond",
  recover: "Recover",
};

export const TIMELINE_KIND_LABELS: Record<TimelineEntryKind, string> = {
  detection: "Detection",
  triage: "Triage",
  containment: "Containment",
  investigation: "Investigation",
  breach_assessment: "Breach assessment",
  notification: "Notification",
  eradication: "Eradication",
  recovery: "Recovery",
  communication: "Communication",
  correction: "Correction",
  state_change: "Status change",
  closure: "Closure",
  note: "Note",
};

export const PROCESSING_ROLE_LABELS: Record<BreachProcessingRole, string> = {
  controller: "Controller",
  processor: "Processor",
  both: "Controller and processor",
};

export const BREACH_CIA_LABELS: Record<BreachCiaType, string> = {
  confidentiality: "Confidentiality",
  integrity: "Integrity",
  availability: "Availability",
};

export const BREACH_RISK_LABELS: Record<BreachRiskLevel, string> = {
  unlikely: "Unlikely to risk rights and freedoms",
  likely: "Likely to result in risk",
  high_risk: "Likely to result in high risk",
};

export const NOTIFICATION_DECISION_LABELS: Record<NotificationDecision, string> = {
  pending: "Decision pending",
  notify: "Notify",
  not_required: "Not required",
};

export const ART34_EXEMPTION_LABELS: Record<Art34ExemptionBasis, string> = {
  encryption_unintelligible: "Data encrypted or otherwise unintelligible — Art. 34(3)(a)",
  risk_mitigated: "Subsequent measures eliminated high risk — Art. 34(3)(b)",
  disproportionate_effort_public_notice: "Disproportionate effort; public communication used — Art. 34(3)(c)",
};

export const DEFAULT_SEVERITY_TIERS: readonly SeverityTierSetting[] = [
  {
    severity: "critical",
    code: "sev-1",
    label: "Critical",
    criteria: "Confirmed production compromise, unauthorized access to customer or sensitive personal data, active ransomware/destructive event, or total critical service outage.",
    initialResponseSlaMinutes: null,
  },
  {
    severity: "high",
    code: "sev-2",
    label: "High",
    criteria: "Single non-root account compromise, lost or stolen endpoint with unconfirmed encryption, partial-impact exploitation, or degraded security controls.",
    initialResponseSlaMinutes: null,
  },
  {
    severity: "medium",
    code: "sev-3",
    label: "Medium",
    criteria: "Isolated policy violation, contained malware on a single managed device with no lateral movement, or misconfiguration caught before confirmed unauthorized access.",
    initialResponseSlaMinutes: null,
  },
  {
    severity: "low",
    code: "sev-4",
    label: "Low / Security Event",
    criteria: "Blocked phishing, noisy scanning, false positive, or minor operational anomaly with no unauthorized access or data impact.",
    initialResponseSlaMinutes: null,
  },
];

export const DEFAULT_ART33_CHECKLIST: readonly ChecklistItemDefinition[] = [
  {
    id: "art33_nature_and_counts",
    label: "Nature of breach, categories and approximate counts of data subjects and personal data records",
    citation: "GDPR Art. 33(3)(a)",
  },
  {
    id: "art33_dpo_contact",
    label: "Name and contact details of the Data Protection Officer or other contact point",
    citation: "GDPR Art. 33(3)(b)",
  },
  {
    id: "art33_likely_consequences",
    label: "Likely consequences of the personal data breach",
    citation: "GDPR Art. 33(3)(c)",
  },
  {
    id: "art33_measures_taken",
    label: "Measures taken or proposed to address the breach and mitigate adverse effects",
    citation: "GDPR Art. 33(3)(d)",
  },
  {
    id: "art33_delay_reasons",
    label: "Explicit written reasons for delay when submitted after 72 hours",
    citation: "GDPR Art. 33(1)",
  },
  {
    id: "art33_phased_scope",
    label: "Initial versus follow-up scope when providing information in phases",
    citation: "GDPR Art. 33(4)",
  },
];

export const DEFAULT_ART34_CHECKLIST: readonly ChecklistItemDefinition[] = [
  {
    id: "art34_plain_language_nature",
    label: "Clear and plain-language description of the nature of the personal data breach",
    citation: "GDPR Art. 34(2)",
  },
  {
    id: "art34_dpo_contact",
    label: "Name and contact details of the DPO or other contact point",
    citation: "GDPR Art. 34(2)",
  },
  {
    id: "art34_likely_consequences",
    label: "Likely consequences of the breach for the affected individual",
    citation: "GDPR Art. 34(2)",
  },
  {
    id: "art34_measures_and_advice",
    label: "Measures taken or proposed and practical steps individuals can take to protect themselves",
    citation: "GDPR Art. 34(2)",
  },
];

export function severityLabel(severity: IncidentSeverity, settings?: IncidentSettings): string {
  const configured = settings?.severityTiers.find((tier) => tier.severity === severity);
  return configured ? configured.label : INCIDENT_SEVERITY_LABELS[severity];
}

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

const ACTIVITY_KIND_LABELS: Record<string, string> = {
  incident_created: "Recorded the incident",
  incident_updated: "Updated incident details",
  incident_state_changed: "Changed incident status",
  incident_owner_changed: "Changed incident owner",
  incident_severity_changed: "Changed incident severity",
  incident_timeline_appended: "Appended a timeline entry",
  incident_breach_updated: "Updated the breach assessment",
  incident_closed: "Closed the incident",
  incident_reopened: "Reopened the incident",
  incident_follow_up_completed: "Completed a follow-up item",
  incident_engagement_pinned: "Pinned incident to an audit engagement",
  incident_engagement_unpinned: "Removed incident from an audit engagement",
  audit_incident_read: "Read the incident in an audit engagement",
};

export function activityKindLabel(kind: string): string {
  return ACTIVITY_KIND_LABELS[kind] ?? kind.replaceAll("_", " ");
}
