import type { WorkspaceAccess } from "../api";
import { governanceHref, parseGovernanceRoute } from "../internal-audits/route";
import { workspaceHref } from "../routes/paths";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type AuditsView = "engagements" | "internal-audits" | "questionnaires" | "findings";

export type AuditsSectionId =
  | "engagements"
  | "internal-audits"
  | "management-reviews"
  | "corrective-actions"
  | "questionnaires"
  | "findings";

export type AuditsNavItem = {
  id: Exclude<AuditsSectionId, "corrective-actions">;
  label: string;
  href: string;
  search: string;
};

export const AUDITS_VIEW_ORDER: readonly AuditsView[] = [
  "engagements",
  "internal-audits",
  "questionnaires",
  "findings",
];

export function isAuditsView(view: WorkspaceView | undefined): view is AuditsView {
  return view === "engagements" || view === "internal-audits" || view === "questionnaires" || view === "findings";
}

export function firstAllowedAuditsView(access: WorkspaceAccess | undefined): AuditsView | undefined {
  if (!access) return undefined;
  const first = visibleAuditsSections(access)[0];
  return first?.id === "management-reviews" ? "internal-audits" : first?.id;
}

export function firstAllowedAuditsHref(access: WorkspaceAccess | undefined): string | undefined {
  const first = visibleAuditsSections(access)[0];
  if (first) return first.href;
  // Older bookmarks can belong to a member whose only sections moved to Program.
  if (access && !isRoleRestricted(access, "internal-audits")) return governanceHref({ section: "corrective-actions" });
  if (access && !isRoleRestricted(access, "access-reviews")) return workspaceHref("access-reviews");
  return undefined;
}

export function visibleAuditsSections(access: WorkspaceAccess | undefined): readonly AuditsNavItem[] {
  if (!access) return [];
  const items: AuditsNavItem[] = [];
  if (!isRoleRestricted(access, "engagements")) {
    items.push({
      id: "engagements",
      label: "Audit engagements",
      href: workspaceHref("engagements"),
      search: "?view=engagements",
    });
  }
  if (!isRoleRestricted(access, "internal-audits")) {
    if (access.role === "reviewer" || reachesSection(access, "internalAuditsRegister")) {
      items.push({
        id: "internal-audits",
        label: "Internal audits",
        href: governanceHref({ section: "audits" }),
        search: "?view=internal-audits",
      });
    }
    if (access.role === "reviewer" || reachesSection(access, "managementReviewsRegister")) {
      items.push({
        id: "management-reviews",
        label: "Management reviews",
        href: governanceHref({ section: "reviews" }),
        search: "?view=internal-audits&section=reviews",
      });
    }
  }
  if (!isRoleRestricted(access, "questionnaires")) {
    items.push({
      id: "questionnaires",
      label: "Questionnaires",
      href: workspaceHref("questionnaires"),
      search: "?view=questionnaires",
    });
  }
  if (!isRoleRestricted(access, "findings")) {
    items.push({
      id: "findings",
      label: "External findings",
      href: workspaceHref("findings"),
      search: "?view=findings",
    });
  }
  return items;
}

export function resolveActiveSectionId(
  view: AuditsView,
  search: string,
  access: WorkspaceAccess | undefined,
): AuditsSectionId {
  if (view === "engagements") return "engagements";
  if (view === "findings") return "findings";
  if (view === "questionnaires") return "questionnaires";
  const canReadProgramRecords = Boolean(
    access && (access.role === "reviewer" || reachesSection(access, "internalAuditsRegister")),
  );
  if (!canReadProgramRecords) return "corrective-actions";
  const { section } = parseGovernanceRoute(search);
  if (section === "reviews") return "management-reviews";
  if (section === "corrective-actions") return "corrective-actions";
  return "internal-audits";
}

export function sectionLabel(id: AuditsSectionId): string {
  switch (id) {
    case "engagements":
      return "Audit engagements";
    case "internal-audits":
      return "Internal audits";
    case "management-reviews":
      return "Management reviews";
    case "corrective-actions":
      return "Corrective actions";
    case "questionnaires":
      return "Questionnaires";
    case "findings":
      return "External findings";
  }
}

/** The title of the Audits page while its sections are tabs under it; one section or a record keeps its own. */
export function auditsAreaTitle(view: AuditsView, access: WorkspaceAccess | undefined, search: string): string | undefined {
  if (resolveActiveSectionId(view, search, access) === "corrective-actions") return undefined;
  return !isAuditsDetailSearch(view, search) && visibleAuditsSections(access).length > 1 ? "Audits" : undefined;
}

export function isAuditsDetailSearch(view: AuditsView, search: string): boolean {
  const params = new URLSearchParams(search);
  if (view === "engagements") {
    return Boolean(params.get("engagement")?.trim());
  }
  if (view === "internal-audits") {
    return Boolean(
      params.get("audit")?.trim()
      || params.get("review")?.trim()
      || params.get("nonconformity")?.trim(),
    );
  }
  if (view === "questionnaires") {
    return Boolean(params.get("questionnaire")?.trim());
  }
  return Boolean(params.get("finding")?.trim());
}
