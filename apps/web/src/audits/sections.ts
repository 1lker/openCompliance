import type { WorkspaceAccess } from "../api";
import { governanceHref, parseGovernanceRoute } from "../internal-audits/route";
import { workspaceHref } from "../routes/paths";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type AuditsView = "engagements" | "internal-audits" | "access-reviews" | "questionnaires" | "findings";

export type AuditsSectionId =
  | "engagements"
  | "internal-audits"
  | "management-reviews"
  | "corrective-actions"
  | "access-reviews"
  | "questionnaires"
  | "findings";

export type AuditsNavItem = {
  id: AuditsSectionId;
  label: string;
  href: string;
  search: string;
};

export const AUDITS_VIEW_ORDER: readonly AuditsView[] = [
  "engagements",
  "internal-audits",
  "access-reviews",
  "questionnaires",
  "findings",
];

export function isAuditsView(view: WorkspaceView | undefined): view is AuditsView {
  return view === "engagements" || view === "internal-audits" || view === "access-reviews" || view === "questionnaires" || view === "findings";
}

export function firstAllowedAuditsView(access: WorkspaceAccess | undefined): AuditsView | undefined {
  if (!access) return undefined;
  return AUDITS_VIEW_ORDER.find((view) => !isRoleRestricted(access, view));
}

export function firstAllowedAuditsHref(access: WorkspaceAccess | undefined): string | undefined {
  const first = firstAllowedAuditsView(access);
  return first ? workspaceHref(first) : undefined;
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
    items.push({
      id: "corrective-actions",
      label: "Corrective actions",
      href: governanceHref({ section: "corrective-actions" }),
      search: "?view=internal-audits&section=corrective-actions",
    });
  }
  if (!isRoleRestricted(access, "access-reviews")) {
    items.push({
      id: "access-reviews",
      label: "Access reviews",
      href: workspaceHref("access-reviews"),
      search: "?view=access-reviews",
    });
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
  if (view === "access-reviews") return "access-reviews";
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
    case "access-reviews":
      return "Access reviews";
    case "questionnaires":
      return "Questionnaires";
    case "findings":
      return "External findings";
  }
}

/** The title of the Audits page while its sections are tabs under it; one section or a record keeps its own. */
export function auditsAreaTitle(view: AuditsView, access: WorkspaceAccess | undefined, search: string): string | undefined {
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
  if (view === "access-reviews") {
    return Boolean(params.get("review")?.trim());
  }
  if (view === "questionnaires") {
    return Boolean(params.get("questionnaire")?.trim());
  }
  return Boolean(params.get("finding")?.trim());
}
