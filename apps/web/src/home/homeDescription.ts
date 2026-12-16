import { i18n } from "../i18n";
import type { NextAuditMilestone, Overview, WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/assurance";
import { formatDate } from "../ui/format";

const t = i18n.getFixedT(null, "shell-home");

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
      return t("milestone.asOfTitle", { title, date });
    case "period_starts":
      return t("milestone.startsTitle", { title, date });
    case "period_ends":
      return t("milestone.endsTitle", { title, date: formatDate(dayBefore(milestone.date)) });
    case "access_starts":
      return t("milestone.accessStartsTitle", { title, date });
    case "access_ends":
      return t("milestone.accessEndsTitle", { title, date });
  }
}

/** The milestone's kind and date on their own, for the Next audit tile: "Period ends 31 Dec 2026". */
export function milestoneDate(milestone: NextAuditMilestone): string {
  const date = formatDate(milestone.date);
  switch (milestone.kind) {
    case "as_of":
      return t("milestone.asOf", { date });
    case "period_starts":
      return t("milestone.starts", { date });
    case "period_ends":
      return t("milestone.ends", { date: formatDate(dayBefore(milestone.date)) });
    case "access_starts":
      return t("milestone.accessStarts", { date });
    case "access_ends":
      return t("milestone.accessEnds", { date });
  }
}

/**
 * Home's header description (DESIGN.md 4.7, pattern 4): names the workspace (once available via
 * IAN-268, never the raw workspace ID) and the next open audit engagement milestone, falling back
 * cleanly when no open engagement has an upcoming milestone.
 */
export function homeDescription({ access, overview, workspaceName }: HomeDescriptionInput): string {
  if (access.workspaceId === "demo") return t("home.checkCoverageAndRecentChecksFor");
  const trimmedWorkspace = workspaceName?.trim();
  const milestone = overview?.nextAuditMilestone;
  const description = milestone ? t("milestone.next", { milestone: formatMilestone(milestone) }) : t("home.whatNeedsAttentionProgramCoverageAnd");
  return trimmedWorkspace ? t("milestone.workspace", { workspace: trimmedWorkspace, description }) : description;
}
