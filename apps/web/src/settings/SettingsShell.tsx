import { useCallback, useMemo, type ReactNode } from "react";
import { parseMigrationsRoute } from "../migrations/route";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { useIsCompact } from "../ui/breakpoints";
import { InnerNavLayout } from "../ui/layout/InnerNavLayout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import {
  settingsSectionForView,
  visibleSettingsSections,
  type SettingsSectionView,
} from "./sections";
import WorkspaceSettingsSection from "./WorkspaceSettingsSection";

const WORKSPACE_DESCRIPTION = "Workspace identity, sign-in method, and live deployment checks.";
const EMPTY_BREADCRUMBS: readonly BreadcrumbSegment[] = [];

export type SettingsShellProps = {
  view: SettingsSectionView;
  children: ReactNode;
};

/**
 * Shared Settings frame for all 8 Settings sections (IAN-601):
 * - Desktop (`>= 1024 px`): Astryx inner sidebar (`InnerNavLayout`) beside `Page type="settings"`.
 * - Below `1024 px`: section picker rendered below `Page`'s header (`<h1>Settings</h1>` on
 *   top-level sections when multiple sections are allowed so the active section name is not echoed).
 * - Overrides page type to `"settings"`, sets area-down breadcrumbs (`Settings / <Section>`),
 *   applies canonical Settings titles (`Workspace`, `Activity log`, `Import` on list),
 *   and injects `WorkspaceSettingsSection` above Setup check.
 */
export default function SettingsShell({ view, children }: SettingsShellProps): ReactNode {
  const { access, search, onNavigateSearch } = useWorkspaceRoute();
  const isCompact = useIsCompact();
  const currentSection = settingsSectionForView(view);

  const visibleSections = useMemo(
    () => (access ? visibleSettingsSections(access) : []),
    [access],
  );

  const navGroups = useMemo(
    () => [
      {
        id: "settings",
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
      if (!selected || selected.id === currentSection.id) return;
      onNavigateSearch(`?view=${selected.view}`);
    },
    [currentSection.id, onNavigateSearch, visibleSections],
  );

  const isImportSubRoute = view === "migrations" && parseMigrationsRoute(search).kind !== "list";
  const compactTopLevel = isCompact && visibleSections.length > 1 && !isImportSubRoute;

  const titleOverride = useMemo(() => {
    if (compactTopLevel) return "Settings";
    if (view === "setup-check") return "Workspace";
    if (view === "activity") return "Activity log";
    if (view === "migrations" && !isImportSubRoute) return "Import";
    return undefined;
  }, [compactTopLevel, isImportSubRoute, view]);

  const descriptionOverride = view === "setup-check" ? WORKSPACE_DESCRIPTION : undefined;

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(
    () => (compactTopLevel
      ? EMPTY_BREADCRUMBS
      : [
          { label: "Settings", href: "/settings" },
          { label: currentSection.label, href: currentSection.href },
        ]),
    [compactTopLevel, currentSection.href, currentSection.label],
  );

  const leadingContent = useMemo(
    () => (view === "setup-check" && access ? <WorkspaceSettingsSection access={access} /> : undefined),
    [access, view],
  );

  return (
    <InnerNavLayout
      kind="settings"
      label="Settings sections"
      heading="Settings"
      groups={navGroups}
      activeId={currentSection.id}
      onSelect={handleSelect}
    >
      <PageHostProvider
        pageType="settings"
        title={titleOverride}
        description={descriptionOverride}
        areaBreadcrumbs={areaBreadcrumbs}
        leadingContent={leadingContent}
      >
        {children}
      </PageHostProvider>
    </InnerNavLayout>
  );
}
