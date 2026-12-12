import { useCallback, useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { governanceHref, parseGovernanceRoute } from "../internal-audits/route";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { useIsCompact } from "../ui/breakpoints";
import { InnerNavLayout, type InnerNavGroup } from "../ui/layout/InnerNavLayout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type AuditsView = "engagements" | "internal-audits" | "findings";

type AuditsSectionId =
  | "engagements"
  | "internal-audits"
  | "management-reviews"
  | "corrective-actions"
  | "findings";

type AuditsNavItem = {
  id: AuditsSectionId;
  label: string;
  href: string;
  search: string;
};

const AUDITS_VIEW_ORDER: readonly AuditsView[] = [
  "engagements",
  "internal-audits",
  "findings",
];

const EMPTY_BREADCRUMBS: readonly BreadcrumbSegment[] = [];
const EMPTY_GROUPS: readonly InnerNavGroup[] = [];
const DETAIL_BREADCRUMBS: readonly BreadcrumbSegment[] = [{ label: "Audits" }];

export function isAuditsView(view: WorkspaceView | undefined): view is AuditsView {
  return view === "engagements" || view === "internal-audits" || view === "findings";
}

export function firstAllowedAuditsView(access: WorkspaceAccess | undefined): AuditsView | undefined {
  if (!access) return undefined;
  return AUDITS_VIEW_ORDER.find((view) => !isRoleRestricted(access, view));
}

export function firstAllowedAuditsHref(access: WorkspaceAccess | undefined): string | undefined {
  const first = firstAllowedAuditsView(access);
  return first ? workspaceHref(first) : undefined;
}

function visibleAuditsSections(access: WorkspaceAccess | undefined): readonly AuditsNavItem[] {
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

function resolveActiveSectionId(
  view: AuditsView,
  search: string,
  access: WorkspaceAccess | undefined,
): AuditsSectionId {
  if (view === "engagements") return "engagements";
  if (view === "findings") return "findings";
  const canReadProgramRecords = Boolean(
    access && (access.role === "reviewer" || reachesSection(access, "internalAuditsRegister")),
  );
  if (!canReadProgramRecords) return "corrective-actions";
  const { section } = parseGovernanceRoute(search);
  if (section === "reviews") return "management-reviews";
  if (section === "corrective-actions") return "corrective-actions";
  return "internal-audits";
}

function sectionLabel(id: AuditsSectionId): string {
  switch (id) {
    case "engagements":
      return "Audit engagements";
    case "internal-audits":
      return "Internal audits";
    case "management-reviews":
      return "Management reviews";
    case "corrective-actions":
      return "Corrective actions";
    case "findings":
      return "External findings";
  }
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
  return Boolean(params.get("finding")?.trim());
}

/** True when this desktop Audits route renders an inner sidebar (either AuditsShell or EngagementDetailSheet). */
export function auditsRouteShowsInnerSidebar(
  view: AuditsView | "audits",
  search: string,
  access: WorkspaceAccess | undefined,
): boolean {
  if (!access || isRoleRestricted(access, view)) return false;
  if (view === "audits") return visibleAuditsSections(access).length > 1;
  if (isAuditsDetailSearch(view, search)) {
    return view === "engagements" && access.role !== "tester";
  }
  return visibleAuditsSections(access).length > 1;
}

/**
 * Area host for Audits views (`Audit engagements`, `Internal audits`, `Management reviews`,
 * `Corrective actions`, and `External findings`):
 * - List views on desktop (`>= 1024 px`): Astryx inner sidebar (`InnerNavLayout`) when the member
 *   reaches more than one section, keeping each section's own `<h1>` and linkless `Audits / <Section>`
 *   breadcrumbs so no breadcrumb loops back onto itself.
 * - List views below `1024 px` with multiple sections: `"Audits"` page title, empty breadcrumbs, and
 *   an Astryx `Selector` section picker below `PageHeader` (matching `SettingsShell`).
 * - Single-section roles (Control owner, Tester): omits sidebar and picker, keeps the section's own
 *   title and non-link `Audits / <Section>` breadcrumb.
 * - Record details (`?engagement=`, `?audit=`, `?review=`, `?nonconformity=`, `?finding=`): omits the
 *   Audits inner sidebar (allowing engagement detail to mount its own section nav) and provides a
 *   linkless `Audits` breadcrumb prefix.
 */
export default function AuditsShell({
  view,
  children,
}: {
  view: AuditsView;
  children: ReactNode;
}): ReactNode {
  const { access, search, onNavigateSearch } = useWorkspaceRoute();
  const isCompact = useIsCompact();

  const isDetail = useMemo(() => isAuditsDetailSearch(view, search), [search, view]);

  const visibleSections = useMemo(() => visibleAuditsSections(access), [access]);
  const activeId = useMemo(() => resolveActiveSectionId(view, search, access), [access, search, view]);
  const activeLabel = useMemo(
    () => visibleSections.find((item) => item.id === activeId)?.label ?? sectionLabel(activeId),
    [activeId, visibleSections],
  );

  const navGroups = useMemo<readonly InnerNavGroup[]>(
    () => [
      {
        id: "audits",
        items: visibleSections.map((section) => ({
          id: section.id,
          label: section.label,
          href: section.href,
        })),
      },
    ],
    [visibleSections],
  );

  const handleSelect = useCallback(
    (id: string) => {
      const selected = visibleSections.find((section) => section.id === id);
      if (!selected || selected.id === activeId) return;
      onNavigateSearch(selected.search);
    },
    [activeId, onNavigateSearch, visibleSections],
  );

  const compactTopLevel = !isDetail && isCompact && visibleSections.length > 1;

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(
    () => (isDetail
      ? DETAIL_BREADCRUMBS
      : compactTopLevel
        ? EMPTY_BREADCRUMBS
        : [{ label: "Audits" }, { label: activeLabel }]),
    [activeLabel, compactTopLevel, isDetail],
  );

  return (
    <InnerNavLayout
      label="Audits sections"
      heading="Audits"
      groups={isDetail ? EMPTY_GROUPS : navGroups}
      activeId={activeId}
      onSelect={handleSelect}
      reportPresence={!isDetail}
    >
      <PageHostProvider
        title={compactTopLevel ? "Audits" : undefined}
        areaBreadcrumbs={areaBreadcrumbs}
      >
        {children}
      </PageHostProvider>
    </InnerNavLayout>
  );
}
