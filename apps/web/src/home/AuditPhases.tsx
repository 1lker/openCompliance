import { Text } from "@astryxdesign/core/Text";
import type { AuditEngagement } from "../audit-engagements/types";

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
 * Where the next audit stands among its four phases (preparation until the period starts, the period itself, the
 * auditor's review of the items, then the report), as one line under the tile's review count.
 */
export function AuditPhases({ audit }: { audit: AuditEngagement }) {
  const index = Math.min(auditPhase(audit), PHASES.length - 1);
  const words = auditPhase(audit) === PHASES.length ? "Report issued" : `${PHASES[index]}, phase ${index + 1} of ${PHASES.length}`;
  return <Text type="supporting" color="secondary">{words}</Text>;
}
