import type { NextAuditMilestone } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { formatDate } from "../ui/format";

const milestoneLabels = {
  as_of: "As of",
  period_starts: "Period starts",
  period_ends: "Period ends",
  access_starts: "Audit access starts",
  access_ends: "Audit access ends",
} satisfies Record<NextAuditMilestone["kind"], string>;

export function milestoneDay({ kind, date }: NextAuditMilestone): string {
  // The audit period ends at an exclusive boundary. Show its last included day.
  return kind === "period_ends" ? dayBefore(date) : date;
}

export function milestoneDate(milestone: NextAuditMilestone): string {
  return `${milestoneLabels[milestone.kind]} ${formatDate(milestoneDay(milestone))}`;
}

export function auditLabel({ kind }: NextAuditMilestone): string {
  switch (kind) {
    case "as_of":
      return "Audit as of";
    case "period_starts":
    case "period_ends":
      return `Audit ${milestoneLabels[kind].toLowerCase()}`;
    default:
      return milestoneLabels[kind];
  }
}

export function frameworkCount(count: number): string {
  if (count === 0) return "No active frameworks";
  return count === 1 ? "1 active framework" : `${count} active frameworks`;
}
