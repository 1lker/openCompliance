import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { isProcessingActivityRecordPath, workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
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

const PRIVACY_HREF = "/privacy";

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
  if (tabs.length <= 1) return null;
  return (
    <TabList value={current} onChange={() => undefined} hasDivider={hasDivider} aria-label="Privacy sections">
      {tabs.map((tab) => (
        <Tab key={tab.view} value={tab.view} label={tab.label} href={workspaceHref(tab.view)} />
      ))}
    </TabList>
  );
}

/**
 * Area host for Privacy views (`Data subject requests` and `Processing activities`).
 * Supplies area tabs on register lists (omitted on detail pages or when <= 1 tab is allowed)
 * and Privacy-down breadcrumbs via `PageHostProvider`.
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

  const areaTabs = !isDetail && allowedTabs.length > 1
    ? <PrivacyTabs current={view} tabs={allowedTabs} />
    : undefined;

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(
    () => (isDetail
      ? [{ label: "Privacy", href: PRIVACY_HREF }]
      : [{ label: "Privacy", href: PRIVACY_HREF }, { label: PRIVACY_LABELS[view] }]),
    [isDetail, view],
  );

  return (
    <PageHostProvider areaTabs={areaTabs} areaBreadcrumbs={areaBreadcrumbs}>
      {children}
    </PageHostProvider>
  );
}
