import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { isProcessingActivityRecordPath, workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AreaNav, ViewTabs } from "../ui/layout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type PrivacyView = "data-subject-requests" | "processing-activities" | "cookie-banner";

const PRIVACY_TABS: readonly { view: PrivacyView; label: string }[] = [
  { view: "data-subject-requests", label: "Data subject requests" },
  { view: "processing-activities", label: "Processing activities" },
  { view: "cookie-banner", get label() { return i18n.t("cookies.name"); } },
];

const EMPTY_BREADCRUMBS: readonly BreadcrumbSegment[] = [];
const DETAIL_BREADCRUMBS: readonly BreadcrumbSegment[] = [{ label: "Program" }, { label: "Privacy" }];

export function isPrivacyView(view: WorkspaceView | undefined): view is PrivacyView {
  return view === "data-subject-requests" || view === "cookie-banner" || view === "processing-activities";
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
  const { t } = useTranslation();
  const tabs = useMemo(
    () => (access ? PRIVACY_TABS.filter((tab) => !isRoleRestricted(access, tab.view)) : []).map((tab) => ({
      id: tab.view,
      label: tab.view === "cookie-banner" ? t("cookies.name") : tab.label,
      href: workspaceHref(tab.view),
    })),
    [access, t],
  );
  return <ViewTabs label="Privacy sections" tabs={tabs} currentId={view} end={end} />;
}

function isPrivacyDetail(view: PrivacyView, search: string, locationHref: string): boolean {
  if (view === "data-subject-requests") {
    return Boolean(new URLSearchParams(search).get("request")?.trim());
  }
  const pathname = locationHref.split(/[?#]/, 1)[0] ?? "";
  return isProcessingActivityRecordPath(pathname);
}

/** The title of the Privacy page while its sections are tabs under it; one section or a record keeps its own. */
export function privacyAreaTitle(
  view: PrivacyView,
  access: WorkspaceAccess | undefined,
  search: string,
  locationHref: string,
): string | undefined {
  const sections = access ? PRIVACY_TABS.filter((tab) => !isRoleRestricted(access, tab.view)) : [];
  return !isPrivacyDetail(view, search, locationHref) && sections.length > 1 ? "Privacy" : undefined;
}

/**
 * Area host for Privacy views (`Data subject requests` and `Processing activities`).
 * Multi-tab list views are the top-level Privacy page: the title `"Privacy"` over plain `AreaNav`
 * section links and no breadcrumb. Single-tab roles keep their list title. Record details keep their
 * own title with linkless Program and Privacy ancestors.
 */
export default function PrivacyShell({
  view,
  children,
}: {
  view: PrivacyView;
  children: ReactNode;
}): ReactNode {
  const { access, search, locationHref } = useWorkspaceRoute();

  const isDetail = useMemo(() => isPrivacyDetail(view, search, locationHref), [locationHref, search, view]);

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
      title={privacyAreaTitle(view, access, search, locationHref)}
      areaTabs={areaTabs}
      areaBreadcrumbs={isDetail ? DETAIL_BREADCRUMBS : isMultiTabList ? EMPTY_BREADCRUMBS : undefined}
    >
      {children}
    </PageHostProvider>
  );
}
