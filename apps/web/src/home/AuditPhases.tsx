import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { dayBefore } from "../audit-engagements/assurance";
import type { AuditEngagement } from "../audit-engagements/types";
import { DateText } from "../ui/DateText";
import { useIsCompact } from "../ui/breakpoints";

const PHASES = ["Preparation", "Audit period", "Auditor review", "Report"] as const;

/**
 * Which phase the audit is in, from what the server says about it, never from this device's clock: its period has
 * not started, is running or has ended, and the audit is completed once the auditor closes it.
 */
export function auditPhase(audit: Pick<AuditEngagement, "periodState" | "completedAt" | "state">): number {
  if (audit.completedAt || audit.state === "completed") return PHASES.length;
  if (audit.periodState === "ended") return 2;
  if (audit.periodState === "in_progress") return 1;
  return 0;
}

/**
 * The next audit's phases in order (Home's audit-phase timeline): preparation until the period starts, the period
 * itself, the auditor's review of the items, then the report. Each phase carries the one date or count that tells
 * where it stands.
 */
export function AuditPhases({ audit }: { audit: AuditEngagement }) {
  const isWide = !useIsCompact();
  const active = auditPhase(audit);
  const reviewed = audit.reviewedItems ?? Math.max(0, audit.reviewItems - audit.itemsToReview);
  const lastDay = dayBefore(audit.periodUntil);
  const details = [
    <>Until <DateText value={audit.periodFrom} /></>,
    <><DateText value={audit.periodFrom} /> to <DateText value={lastDay} /></>,
    audit.reviewItems > 0 ? <>{reviewed} of {audit.reviewItems} reviewed</> : audit.accessStartsOn
      ? <>From <DateText value={audit.accessStartsOn} /></>
      : null,
    audit.completedAt ? <><DateText value={audit.completedAt} /></> : null,
  ];
  return (
    <Stepper activeStep={active} label="Audit phases" orientation={isWide ? "horizontal" : "vertical"} density="compact">
      {PHASES.map((phase, index) => (
        <Step key={phase} step={index} label={phase} density="compact">
          {details[index] && <Text type="supporting" color="secondary">{details[index]}</Text>}
        </Step>
      ))}
    </Stepper>
  );
}
