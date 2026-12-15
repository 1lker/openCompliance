import { Step, Stepper } from "@astryxdesign/core/Stepper";
import type { AuditEngagement } from "../audit-engagements/types";

/** In a tile too narrow for four steps, Astryx's own collapse names the current phase only; its default step width is kept. */
const COLLAPSED_TO_CURRENT = { minimumStepWidth: 112, collapsedVariant: "withLabel" } as const;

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
 * itself, the auditor's review of the items, then the report. The tile above already names the time left and the
 * review count, so the phases carry only their names.
 */
export function AuditPhases({ audit }: { audit: AuditEngagement }) {
  const active = auditPhase(audit);
  return (
    <Stepper activeStep={active} label="Audit phases" orientation="horizontal" horizontalOptions={COLLAPSED_TO_CURRENT}>
      {PHASES.map((phase, index) => (
        <Step key={phase} step={index} label={phase} />
      ))}
    </Stepper>
  );
}
