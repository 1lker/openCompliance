import { useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { isProcessingActivityRecordPath, workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AreaNav, ViewTabs } from "../ui/layout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type PrivacyView = "data-subject-requests" | "processing-activities";

const PRIVACY_TABS: readonly { view: PrivacyView; label: string }[] = [
  { view: "data-subject-requests", label: "Data subject requests" },
  { view: "processing-activities", label: "Processing activities" },
];

const DETAIL_BREADCRUMBS: readonly BreadcrumbSegment[] = [{ label: "Privacy" }];

export function isPrivacyView(view: WorkspaceView | undefined): view is PrivacyView {
  return view === "data-subject-requests" || view === "processing-activities";
}

export function firstAllowedPrivacyView(access: WorkspaceAccess | undefined): PrivacyView | undefined {
  if (!access) return undefined;
  return PRIVACY_TABS.find((tab) => !isRoleRestricted(access, tab.view))?.view;
}

export function firstAllowedPrivacyHref(access: WorkspaceAccess | undefined): string | undefined {
  const first = firstAllowedPrivacyView(access);
  return first ? workspaceHref(first) : undefined;
}

function PrivacyTabs({
  current,
  tabs,
  hasDivider = false,
}: {
  current: PrivacyView;
  tabs: readonly { view: PrivacyView; label: string }[];
  hasDivider?: boolean;
}) {
  return (
    <AreaNav
      label="Privacy sections"
      currentId={current}
      hasDivider={hasDivider}
      items={tabs.map((tab) => ({
        id: tab.view,
        label: tab.label,
        href: workspaceHref(tab.view),
      }))}
    />
  );
}

/**
 * The Privacy sections row of a list page (tabs.md, toolbar.md): the member's allowed sections as plain text tabs,
 * with the open list's search, filters and count at the right end of the same row. A member who may open one section
 * gets no tabs and the row holds only `end`. List pages pass it to a nested `PageHostProvider` as `areaTabs`.
 */
export function PrivacyListTabs({ view, end }: { view: PrivacyView; end?: ReactNode }) {
  const { access } = useWorkspaceRoute();
  const tabs = useMemo(
    () => (access ? PRIVACY_TABS.filter((tab) => !isRoleRestricted(access, tab.view)) : []).map((tab) => ({
      id: tab.view,
      label: tab.label,
      href: workspaceHref(tab.view),
    })),
    [access],
  );
  return <ViewTabs label="Privacy sections" tabs={tabs} currentId={view} end={end} />;
}

/**
 * Area host for Privacy views (`Data subject requests` and `Processing activities`).
 * Multi-tab list views use the title `"Privacy"` over plain `AreaNav` section links, with no
 * breadcrumb or description. Single-tab roles keep their list title. Record details keep their
 * own title with a linkless `Privacy` ancestor breadcrumb.
 */
export default function PrivacyShell({
  view,
  children,
}: {
  view: PrivacyView;
  children: ReactNode;
}): ReactNode {
  const { access, search, locationHref } = useWorkspaceRoute();

  const isDetail = useMemo(() => {
    if (view === "data-subject-requests") {
      return Boolean(new URLSearchParams(search).get("request")?.trim());
    }
    const pathname = locationHref.split(/[?#]/, 1)[0] ?? "";
    return isProcessingActivityRecordPath(pathname);
  }, [locationHref, search, view]);

  const allowedTabs = useMemo(
    () => (access ? PRIVACY_TABS.filter((tab) => !isRoleRestricted(access, tab.view)) : []),
    [access],
  );

  const isMultiTabList = !isDetail && allowedTabs.length > 1;

  const areaTabs = isMultiTabList
    ? <PrivacyTabs current={view} tabs={allowedTabs} />
    : undefined;

  return (
    <PageHostProvider
      title={isMultiTabList ? "Privacy" : undefined}
      areaTabs={areaTabs}
      areaBreadcrumbs={isDetail ? DETAIL_BREADCRUMBS : undefined}
    >
      {children}
    </PageHostProvider>
  );
}
