import { useCallback, useMemo, type ReactNode } from "react";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { useIsCompact } from "../ui/breakpoints";
import { InnerNavLayout, type InnerNavGroup } from "../ui/layout/InnerNavLayout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import {
  isAuditsDetailSearch,
  resolveActiveSectionId,
  sectionLabel,
  visibleAuditsSections,
  type AuditsView,
} from "./sections";

export {
  auditsRouteShowsInnerSidebar,
  firstAllowedAuditsHref,
  firstAllowedAuditsView,
  isAuditsDetailSearch,
  isAuditsView,
  type AuditsView,
} from "./sections";

const EMPTY_BREADCRUMBS: readonly BreadcrumbSegment[] = [];
const EMPTY_GROUPS: readonly InnerNavGroup[] = [];
const DETAIL_BREADCRUMBS: readonly BreadcrumbSegment[] = [{ label: "Audits" }];

/**
 * Area host for Audits views (`Audit engagements`, `Internal audits`, `Management reviews`,
 * `Corrective actions`, `Access reviews`, and `External findings`):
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
