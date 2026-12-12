import type { NextAuditMilestone, Overview, WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { formatDate } from "../ui/format";

export type HomeDescriptionInput = {
  access: WorkspaceAccess;
  overview?: Overview;
  /** Workspace display name when available (IAN-268); never pass raw workspaceId. */
  workspaceName?: string | null;
};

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

/**
 * Live audit milestone line shown on Home when an open audit engagement has an upcoming date
 * (never printed in demo workspaces and never printing a generic page-description sentence per R3).
 */
export function homeAuditMilestone({ access, overview, workspaceName }: HomeDescriptionInput): string | undefined {
  if (access.workspaceId === "demo") return undefined;
  const milestone = overview?.nextAuditMilestone;
  if (!milestone) return undefined;
  const trimmedWorkspace = workspaceName?.trim();
  const prefix = trimmedWorkspace ? `${trimmedWorkspace} · ` : "";
  return `${prefix}Next audit milestone: ${formatMilestone(milestone)}.`;
}
