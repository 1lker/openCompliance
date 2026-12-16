import { i18n } from "../i18n";
import type { AuditEngagement } from "../audit-engagements/types";
import { PhaseTrack } from "../ui/layout";

const t = i18n.getFixedT(null, "shell-home");

const phases = () => [t("home.preparation"), t("home.auditPeriod"), t("home.auditorReview"), t("home.report")] as const;

/**
 * Which phase the audit is in, from what the server says about it, never from this device's clock: its period has
 * not started, is running or has ended, and the audit is completed once the auditor closes it.
 */
export function auditPhase(audit: Pick<AuditEngagement, "periodState" | "completedAt" | "state">): number {
  if (audit.completedAt || audit.state === "completed") return phases().length;
  if (audit.periodState === "ended") return 2;
  if (audit.periodState === "in_progress") return 1;
  return 0;
}

/**
 * The next audit's phases in order (Home's audit-phase track): preparation until the period starts, the period itself,
 * the auditor's review of the items, then the report, as one horizontal track with the current phase marked. Where the
 * four names do not fit, only the current one is named under the track.
 */
export function AuditPhases({ audit }: { audit: AuditEngagement }) {
  return <PhaseTrack steps={phases()} current={auditPhase(audit)} label={t("home.auditPhases")} />;
}
