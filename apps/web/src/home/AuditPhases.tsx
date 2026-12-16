import { Step, Stepper } from "@astryxdesign/core/Stepper";
import type { AuditEngagement } from "../audit-engagements/types";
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
 * itself, the auditor's review of the items, then the report. On a wide screen they run down the Next audit block in
 * the facts column, one row each, so a phase name never breaks in a narrow column. Below 1024 px the block sits above
 * the queue, so the phases run across in one row, and where four do not fit, Stepper shows only the current one over
 * its track; the queue stays near the top. The lines above already name the next date and the review count, so the
 * phases carry only their names.
 */
export function AuditPhases({ audit }: { audit: AuditEngagement }) {
  const active = auditPhase(audit);
  const isCompact = useIsCompact();
  return (
    <Stepper activeStep={active} label="Audit phases" orientation={isCompact ? "horizontal" : "vertical"}>
      {PHASES.map((phase, index) => (
        <Step key={phase} step={index} label={phase} />
      ))}
    </Stepper>
  );
}
