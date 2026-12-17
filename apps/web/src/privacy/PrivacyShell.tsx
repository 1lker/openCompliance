import { useTranslation } from "react-i18next";
import { useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { translate } from "../i18n/privacy";
import { isProcessingActivityRecordPath, workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AreaNav, ViewTabs } from "../ui/layout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type PrivacyView = "data-subject-requests" | "processing-activities" | "dpias" | "transfer-assessments" | "cookie-banner";

const PRIVACY_VIEWS: readonly PrivacyView[] = ["data-subject-requests", "processing-activities", "dpias", "transfer-assessments", "cookie-banner"];
const EMPTY_BREADCRUMBS: readonly BreadcrumbSegment[] = [];

export function isPrivacyView(view: WorkspaceView | undefined): view is PrivacyView {
  return view === "data-subject-requests" || view === "dpias" || view === "transfer-assessments" || view === "cookie-banner" || view === "processing-activities";
}

export function firstAllowedPrivacyView(access: WorkspaceAccess | undefined): PrivacyView | undefined {
  return allowedViews(access)[0];
}

export function firstAllowedPrivacyHref(access: WorkspaceAccess | undefined): string | undefined {
  const first = firstAllowedPrivacyView(access);
  return first ? workspaceHref(first) : undefined;
}

function allowedViews(access: WorkspaceAccess | undefined) {
  return access ? PRIVACY_VIEWS.filter((view) => !isRoleRestricted(access, view)) : [];
}

function usePrivacyTabs(access: WorkspaceAccess | undefined) {
  const { t } = useTranslation("privacy");
  return useMemo(() => allowedViews(access).map((view) => ({
    id: view,
    label: view === "cookie-banner" ? t("cookies.name") : t(`navigation.${view}`),
    href: workspaceHref(view),
  })), [access, t]);
}

/**
 * The Privacy sections row of a list page (tabs.md, toolbar.md): the member's allowed sections as plain text tabs,
 * with the open list's search, filters and count at the right end of the same row. A member who may open one section
 * gets no tabs and the row holds only `end`. List pages pass it to a nested `PageHostProvider` as `areaTabs`.
 */
export function PrivacyListTabs({ view, end }: { view: PrivacyView; end?: ReactNode }) {
  const { access } = useWorkspaceRoute();
  const { t } = useTranslation("privacy");
  const tabs = usePrivacyTabs(access);
  return <ViewTabs label={t("navigation.sections")} tabs={tabs} currentId={view} end={end} />;
}

function isPrivacyDetail(view: PrivacyView, search: string, locationHref: string): boolean {
  if (view === "dpias" || view === "transfer-assessments") return Boolean(new URLSearchParams(search).get("record"));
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
  return !isPrivacyDetail(view, search, locationHref) && allowedViews(access).length > 1
    ? translate("navigation.privacy")
    : undefined;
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
  const { t } = useTranslation("privacy");
  const tabs = usePrivacyTabs(access);
  const isDetail = isPrivacyDetail(view, search, locationHref);
  const detailBreadcrumbs = useMemo(() => [
    { label: t("navigation.program") }, { label: t("navigation.privacy") },
  ], [t]);
  const isMultiTabList = !isDetail && tabs.length > 1;
  const areaTabs = isMultiTabList
    ? <AreaNav label={t("navigation.sections")} currentId={view} items={tabs} />
    : undefined;

  return (
    <PageHostProvider
      title={isMultiTabList ? t("navigation.privacy") : undefined}
      areaTabs={areaTabs}
      areaBreadcrumbs={isDetail ? detailBreadcrumbs : isMultiTabList ? EMPTY_BREADCRUMBS : undefined}
    >
      {children}
    </PageHostProvider>
  );
}
