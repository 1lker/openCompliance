import { useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { isProcessingActivityRecordPath, workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AreaNav } from "../ui/layout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type PrivacyView = "data-subject-requests" | "processing-activities";

const PRIVACY_TABS: readonly { view: PrivacyView; label: string }[] = [
  { view: "data-subject-requests", label: "Data subject requests" },
  { view: "processing-activities", label: "Processing activities" },
];

const PRIVACY_LABELS: Record<PrivacyView, string> = {
  "data-subject-requests": "Data subject requests",
  "processing-activities": "Processing activities",
};

const PRIVACY_AREA_DESCRIPTION = "Data subject requests and GDPR Article 30 processing activities.";
const REVIEWER_DSR_DESCRIPTION = "Pseudonymized data subject requests selected for your open audit engagements.";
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
 * Area host for Privacy views (`Data subject requests` and `Processing activities`).
 * On multi-tab list views, uses `"Privacy"` with a Privacy-wide description, `Privacy / <List>`
 * linkless ancestor breadcrumbs, and plain `AreaNav` section links. Single-tab roles keep their
 * list title (with a read-only description for Reviewer) and linkless `Privacy / <List>`
 * breadcrumbs; record details keep their own title with a linkless `Privacy` ancestor breadcrumb.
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

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(
    () => (isDetail
      ? DETAIL_BREADCRUMBS
      : [{ label: "Privacy" }, { label: PRIVACY_LABELS[view] }]),
    [isDetail, view],
  );

  const descriptionOverride = isMultiTabList
    ? PRIVACY_AREA_DESCRIPTION
    : !isDetail && access?.role === "reviewer" && view === "data-subject-requests"
      ? REVIEWER_DSR_DESCRIPTION
      : undefined;

  return (
    <PageHostProvider
      title={isMultiTabList ? "Privacy" : undefined}
      description={descriptionOverride}
      areaTabs={areaTabs}
      areaBreadcrumbs={areaBreadcrumbs}
    >
      {children}
    </PageHostProvider>
  );
}
