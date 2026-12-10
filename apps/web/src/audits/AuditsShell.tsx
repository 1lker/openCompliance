import { Tab, TabList } from "@astryxdesign/core/TabList";
import { useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type AuditsView = "engagements" | "internal-audits" | "findings";

const AUDITS_TABS: readonly { view: AuditsView; label: string }[] = [
  { view: "engagements", label: "Audit engagements" },
  { view: "internal-audits", label: "Internal audits" },
  { view: "findings", label: "External findings" },
];

const AUDITS_LABELS: Record<AuditsView, string> = {
  engagements: "Audit engagements",
  "internal-audits": "Internal audits",
  findings: "External findings",
};

const AUDITS_HREF = "/audits";

export function isAuditsView(view: WorkspaceView | undefined): view is AuditsView {
  return view === "engagements" || view === "internal-audits" || view === "findings";
}

export function firstAllowedAuditsView(access: WorkspaceAccess | undefined): AuditsView | undefined {
  if (!access) return undefined;
  return AUDITS_TABS.find((tab) => !isRoleRestricted(access, tab.view))?.view;
}

export function firstAllowedAuditsHref(access: WorkspaceAccess | undefined): string | undefined {
  const first = firstAllowedAuditsView(access);
  return first ? workspaceHref(first) : undefined;
}

function AuditsTabs({
  current,
  tabs,
  hasDivider = false,
}: {
  current: AuditsView;
  tabs: readonly { view: AuditsView; label: string }[];
  hasDivider?: boolean;
}) {
  if (tabs.length <= 1) return null;
  return (
    <TabList value={current} onChange={() => undefined} hasDivider={hasDivider} aria-label="Audits sections">
      {tabs.map((tab) => (
        <Tab key={tab.view} value={tab.view} label={tab.label} href={workspaceHref(tab.view)} />
      ))}
    </TabList>
  );
}

/**
 * Area host for Audits views (`Audit engagements`, `Internal audits`, and `External findings`).
 * On multi-tab list views, uses `"Audits"` as the page title, omits breadcrumbs, and lets the
 * active area tab name the list; single-tab roles keep their list title and `Audits / <List>`
 * breadcrumb, and record details keep their own title with an `Audits` ancestor breadcrumb.
 */
export default function AuditsShell({
  view,
  children,
}: {
  view: AuditsView;
  children: ReactNode;
}): ReactNode {
  const { access, search } = useWorkspaceRoute();

  const isDetail = useMemo(() => {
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
  }, [search, view]);

  const allowedTabs = useMemo(
    () => (access ? AUDITS_TABS.filter((tab) => !isRoleRestricted(access, tab.view)) : []),
    [access],
  );

  const isMultiTabList = !isDetail && allowedTabs.length > 1;

  const areaTabs = isMultiTabList
    ? <AuditsTabs current={view} tabs={allowedTabs} />
    : undefined;

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(
    () => (isDetail
      ? [{ label: "Audits", href: AUDITS_HREF }]
      : isMultiTabList
        ? []
        : [{ label: "Audits", href: AUDITS_HREF }, { label: AUDITS_LABELS[view] }]),
    [isDetail, isMultiTabList, view],
  );

  return (
    <PageHostProvider
      title={isMultiTabList ? "Audits" : undefined}
      areaTabs={areaTabs}
      areaBreadcrumbs={areaBreadcrumbs}
    >
      {children}
    </PageHostProvider>
  );
}
