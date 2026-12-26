import { translate } from "../i18n/auditEngagements";
import type { WorkspaceAccess } from "../api";
import { governanceHref, parseGovernanceRoute } from "../internal-audits/route";
import { workspaceHref } from "../routes/paths";
import { isAreaHidden } from "../settings/hiddenAreas";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type AuditsView = "engagements" | "internal-audits" | "soc2-documents" | "questionnaires" | "findings" | "trends";

export type AuditsSectionId =
  | "engagements"
  | "internal-audits"
  | "management-reviews"
  | "corrective-actions"
  | "soc2-documents"
  | "questionnaires"
  | "findings"
  | "trends";

export type AuditsNavItem = {
  id: Exclude<AuditsSectionId, "corrective-actions">;
  label: string;
  href: string;
  search: string;
};

export function isAuditsView(view: WorkspaceView | undefined): view is AuditsView {
  return view === "engagements" || view === "internal-audits" || view === "soc2-documents" || view === "questionnaires" || view === "trends" || view === "findings";
}

export function firstAllowedAuditsHref(access: WorkspaceAccess | undefined): string | undefined {
  const first = visibleAuditsSections(access)[0];
  if (first) return first.href;
  // Older bookmarks can belong to a member whose only sections moved to Program.
  if (access && !isRoleRestricted(access, "internal-audits")) return governanceHref({ section: "corrective-actions" });
  if (access && !isRoleRestricted(access, "access-reviews")) return workspaceHref("access-reviews");
  return undefined;
}

/**
 * The Audits sections the member may open, without the ones the workspace switched off. The open one stays, like the
 * open page in the menu: its page says that it is not in the menu.
 */
export function visibleAuditsSections(
  access: WorkspaceAccess | undefined,
  hiddenAreas?: readonly string[],
  openId?: AuditsSectionId,
): readonly AuditsNavItem[] {
  if (!access) return [];
  const items: AuditsNavItem[] = [];
  if (!isRoleRestricted(access, "engagements")) {
    items.push({
      id: "engagements",
      label: translate("auditEngagements"),
      href: workspaceHref("engagements"),
      search: "?view=engagements",
    });
  }
  if (!isRoleRestricted(access, "internal-audits")) {
    if (access.role === "reviewer" || reachesSection(access, "internalAuditsRegister")) {
      items.push({
        id: "internal-audits",
        label: translate("internalAudits"),
        href: governanceHref({ section: "audits" }),
        search: "?view=internal-audits",
      });
    }
    if (access.role === "reviewer" || reachesSection(access, "managementReviewsRegister")) {
      items.push({
        id: "management-reviews",
        label: translate("managementReviews"),
        href: governanceHref({ section: "reviews" }),
        search: "?view=internal-audits&section=reviews",
      });
    }
  }
  if (!isRoleRestricted(access, "soc2-documents")) {
    items.push({
      id: "soc2-documents",
      label: translate("soc2Documents"),
      href: workspaceHref("soc2-documents"),
      search: "?view=soc2-documents",
    });
  }
  if (!isRoleRestricted(access, "questionnaires")) {
    items.push({
      id: "questionnaires",
      label: translate("questionnaires"),
      href: workspaceHref("questionnaires"),
      search: "?view=questionnaires",
    });
  }
  if (!isRoleRestricted(access, "findings")) {
    items.push({
      id: "findings",
      label: translate("externalFindings"),
      href: workspaceHref("findings"),
      search: "?view=findings",
    });
  }
  if (!isRoleRestricted(access, "trends")) {
    items.push({
      id: "trends",
      label: translate("trends"),
      href: workspaceHref("trends"),
      search: "?view=trends",
    });
  }
  // Internal audits and management reviews are switched off together.
  return items.filter(({ id }) => id === openId
    || !isAreaHidden(access, hiddenAreas, id === "management-reviews" ? "internal-audits" : id));
}

export function resolveActiveSectionId(
  view: AuditsView,
  search: string,
  access: WorkspaceAccess | undefined,
): AuditsSectionId {
  if (view === "engagements") return "engagements";
  if (view === "findings") return "findings";
  if (view === "soc2-documents") return "soc2-documents";
  if (view === "questionnaires") return "questionnaires";
  if (view === "trends") return "trends";
  const canReadProgramRecords = Boolean(
    access && (access.role === "reviewer" || reachesSection(access, "internalAuditsRegister")),
  );
  // A member who reads corrective actions only gets that section; one who reads neither is told so under the name of
  // the page the link asked for.
  const isRefused = access !== undefined && isRoleRestricted(access, "internal-audits");
  if (!canReadProgramRecords && !isRefused) return "corrective-actions";
  const { section } = parseGovernanceRoute(search);
  if (section === "reviews") return "management-reviews";
  if (section === "corrective-actions") return "corrective-actions";
  return "internal-audits";
}

export function sectionLabel(id: AuditsSectionId): string {
  switch (id) {
    case "engagements":
      return translate("auditEngagements");
    case "internal-audits":
      return translate("internalAudits");
    case "management-reviews":
      return translate("managementReviews");
    case "corrective-actions":
      return translate("correctiveActions");
    case "soc2-documents":
      return translate("soc2Documents");
    case "questionnaires":
      return translate("questionnaires");
    case "findings":
      return translate("externalFindings");
    case "trends":
      return translate("trends");
  }
}

/** The title of the Audits page while its sections are tabs under it; one section or a record keeps its own. */
export function auditsAreaTitle(
  view: AuditsView,
  access: WorkspaceAccess | undefined,
  search: string,
  hiddenAreas: readonly string[] | undefined,
): string | undefined {
  const openId = resolveActiveSectionId(view, search, access);
  if (openId === "corrective-actions") return undefined;
  return !isAuditsDetailSearch(view, search) && visibleAuditsSections(access, hiddenAreas, openId).length > 1 ? translate("audits") : undefined;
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
  if (view === "soc2-documents") {
    return Boolean(params.get("document")?.trim());
  }
  if (view === "questionnaires") {
    return Boolean(params.get("questionnaire")?.trim());
  }
  if (view === "trends") return false;
  return Boolean(params.get("finding")?.trim());
}
