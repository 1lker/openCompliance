import { translate } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AreaNav, ViewTabs, type AreaNavItem } from "../ui/layout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import {
  auditsAreaTitle,
  isAuditsDetailSearch,
  resolveActiveSectionId,
  sectionLabel,
  visibleAuditsSections,
  type AuditsSectionId,
  type AuditsView,
} from "./sections";

export {
  auditsAreaTitle,
  firstAllowedAuditsHref,
  firstAllowedAuditsView,
  isAuditsDetailSearch,
  isAuditsView,
  type AuditsView,
} from "./sections";

const EMPTY_BREADCRUMBS: readonly BreadcrumbSegment[] = [];
const DETAIL_BREADCRUMBS: readonly BreadcrumbSegment[] = [{ label: translate("audits") }];

/** The member's Audits sections as tab links, each at the address its view always had, and the open one. */
function useAuditsTabs(view: AuditsView): { tabs: readonly AreaNavItem[]; currentId: AuditsSectionId } {
  const { access, search } = useWorkspaceRoute();
  return useMemo(() => ({
    tabs: visibleAuditsSections(access).map((section) => ({ id: section.id, label: section.label, href: section.href })),
    currentId: resolveActiveSectionId(view, search, access),
  }), [access, search, view]);
}

function AuditsListTabs({ view, end }: { view: AuditsView; end?: ReactNode }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { tabs, currentId } = useAuditsTabs(view);
  if (currentId === "corrective-actions") return end;
  return <ViewTabs label={auditT("auditsSections")} tabs={tabs} currentId={currentId} end={end} />;
}

/**
 * The Audits tabs row of a list page (tabs.md, toolbar.md): the member's sections as plain text tabs, with the open
 * list's search, filters and count at the right end of the same row. A member who may open one section gets no tabs
 * and the row holds only `end`; with neither there is no row. List pages pass it to a nested `PageHostProvider` as
 * `areaTabs`.
 */
export function auditsListTabs(access: WorkspaceAccess, view: AuditsView, end: ReactNode): ReactNode {
  const hasEnd = end !== undefined && end !== null && end !== false;
  if (visibleAuditsSections(access).length < 2 && !hasEnd) return undefined;
  return <AuditsListTabs view={view} end={hasEnd ? end : undefined} />;
}

/**
 * Area host for the five Audits sections. Corrective actions shares the governance screen.
 * - List views for a member who reaches more than one section: the page title is `"Audits"` and the
 *   sections are tabs under it, each at the address its view always had; no breadcrumb. A list page
 *   replaces these tabs with `auditsListTabs`, which adds its filters at the end of the same row.
 * - A member who reaches one section only: no tabs; the section keeps its own title and a
 *   non-link `Audits / <Section>` breadcrumb.
 * - Record details (`?engagement=`, `?audit=`, `?review=`, `?nonconformity=`, `?finding=`): no area
 *   tabs and a linkless `Audits` breadcrumb prefix, so the record's own tabs are its only row.
 */
export default function AuditsShell({
  view,
  children,
}: {
  view: AuditsView;
  children: ReactNode;
}): ReactNode {
  const { t: auditT } = useTranslation("audit-engagements");
  const { access, search } = useWorkspaceRoute();
  const { tabs, currentId } = useAuditsTabs(view);
  const isDetail = useMemo(() => isAuditsDetailSearch(view, search), [search, view]);
  const isTabbedList = !isDetail && tabs.length > 1;
  const activeLabel = tabs.find((tab) => tab.id === currentId)?.label ?? sectionLabel(currentId);

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(
    () => (isDetail
      ? DETAIL_BREADCRUMBS
      : isTabbedList
        ? EMPTY_BREADCRUMBS
        : [{ label: translate("audits") }, { label: activeLabel }]),
    [activeLabel, isDetail, isTabbedList],
  );

  if (currentId === "corrective-actions") {
    return <PageHostProvider areaBreadcrumbs={isDetail ? [{ label: auditT("program") }] : EMPTY_BREADCRUMBS}>{children}</PageHostProvider>;
  }

  return (
    <PageHostProvider
      title={auditsAreaTitle(view, access, search)}
      areaTabs={isTabbedList ? <AreaNav label={auditT("auditsSections")} currentId={currentId} items={tabs} /> : null}
      areaBreadcrumbs={areaBreadcrumbs}
    >
      {children}
    </PageHostProvider>
  );
}
