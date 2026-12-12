import { useCallback, useMemo, type ReactNode } from "react";
import { parseMigrationsRoute } from "../migrations/route";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { InnerNavLayout } from "../ui/layout/InnerNavLayout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import {
  settingsSectionForView,
  visibleSettingsSections,
  type SettingsSectionView,
} from "./sections";

const WORKSPACE_DESCRIPTION = "Workspace identity, setup check, handoff signing, and restore drills.";

export type SettingsShellProps = {
  view: SettingsSectionView;
  children: ReactNode;
};

/**
 * Shared Settings frame for all 8 Settings sections (IAN-601, IAN-731):
 * - Desktop (`>= 1024 px`): Astryx inner sidebar (`InnerNavLayout`) beside `Page type="settings"`.
 * - Below `1024 px`: section picker rendered below `Page`'s header while preserving the active
 *   section `<h1>` and `Settings / <Section>` breadcrumbs; suppressed on Import sub-routes (`?new=1`, `?import=...`).
 * - Overrides page type to `"settings"`, sets area-down breadcrumbs (`Settings / <Section>`),
 *   and applies canonical Settings titles (`Workspace`, `Activity log`, `Import` on list).
 */
export default function SettingsShell({ view, children }: SettingsShellProps): ReactNode {
  const { access, search, onNavigateSearch } = useWorkspaceRoute();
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

  const titleOverride = useMemo(() => {
    if (view === "setup-check") return "Workspace";
    if (view === "activity") return "Activity log";
    if (view === "migrations" && !isImportSubRoute) return "Import";
    return undefined;
  }, [isImportSubRoute, view]);

  const descriptionOverride = view === "setup-check" ? WORKSPACE_DESCRIPTION : undefined;

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(
    () => [
      { label: "Settings", href: "/settings" },
      { label: currentSection.label, href: currentSection.href },
    ],
    [currentSection.href, currentSection.label],
  );

  return (
    <InnerNavLayout
      kind="settings"
      label="Settings sections"
      heading="Settings"
      groups={navGroups}
      activeId={currentSection.id}
      onSelect={handleSelect}
      hideCompactPicker={isImportSubRoute}
    >
      <PageHostProvider
        pageType="settings"
        title={titleOverride}
        description={descriptionOverride}
        areaBreadcrumbs={areaBreadcrumbs}
      >
        {children}
      </PageHostProvider>
    </InnerNavLayout>
  );
}
