import type { NextAuditMilestone, Overview, WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { formatDate } from "../ui/format";

export type HomeDescriptionInput = {
  access: WorkspaceAccess;
  overview?: Overview;
  /** Workspace display name when available (IAN-268); never pass raw workspaceId. */
  workspaceName?: string | null;
};

const DEMO_DESCRIPTION = "Check coverage and recent checks for this workspace.";
const FALLBACK_DESCRIPTION = "What needs attention, program coverage and recent activity.";

function formatMilestone(milestone: NextAuditMilestone): string {
  const title = milestone.engagementTitle.trim();
  const date = formatDate(milestone.date);
  switch (milestone.kind) {
    case "as_of":
      return `${title} as of ${date}`;
    case "period_starts":
      return `${title} period starts ${date}`;
    case "period_ends":
      return `${title} period ends ${formatDate(dayBefore(milestone.date))}`;
    case "access_starts":
      return `${title} audit access starts ${date}`;
    case "access_ends":
      return `${title} audit access ends ${date}`;
  }
}

/** The milestone's kind and date on their own, for the Next audit tile: "Period ends 31 Dec 2026". */
export function milestoneDate(milestone: NextAuditMilestone): string {
  const date = formatDate(milestone.date);
  switch (milestone.kind) {
    case "as_of":
      return `As of ${date}`;
    case "period_starts":
      return `Period starts ${date}`;
    case "period_ends":
      return `Period ends ${formatDate(dayBefore(milestone.date))}`;
    case "access_starts":
      return `Audit access starts ${date}`;
    case "access_ends":
      return `Audit access ends ${date}`;
  }
}

/**
 * Home's header description (DESIGN.md 4.7, pattern 4): names the workspace (once available via
 * IAN-268, never the raw workspace ID) and the next open audit engagement milestone, falling back
 * cleanly when no open engagement has an upcoming milestone.
 */
export function homeDescription({ access, overview, workspaceName }: HomeDescriptionInput): string {
  if (access.workspaceId === "demo") return DEMO_DESCRIPTION;
  const trimmedWorkspace = workspaceName?.trim();
  const prefix = trimmedWorkspace ? `${trimmedWorkspace} · ` : "";
  const milestone = overview?.nextAuditMilestone;
  if (milestone) {
    return `${prefix}Next audit milestone: ${formatMilestone(milestone)}.`;
  }
  return `${prefix}${FALLBACK_DESCRIPTION}`;
}
