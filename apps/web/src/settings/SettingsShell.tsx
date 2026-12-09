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
import WorkspaceSettingsSection from "./WorkspaceSettingsSection";

export type SettingsShellProps = {
  view: SettingsSectionView;
  children: ReactNode;
};

/**
 * Shared Settings frame for all 8 Settings sections (IAN-601, SPEC §6.3):
 * - Desktop (`>= 1024 px`): 240 px Astryx inner sidebar (`InnerNavLayout`) beside `Page type="settings"`.
 * - Below `1024 px`: top `Selector` section picker injected into `Page`'s header.
 * - Overrides page type to `"settings"`, sets area-down breadcrumbs (`Settings / <Section>`),
 *   applies canonical Settings titles (`Workspace`, `Activity log`, `Import` on list),
 *   and injects `WorkspaceSettingsSection` below `SetupCheck`'s top facts strip.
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

  const titleOverride = useMemo(() => {
    if (view === "setup-check") return "Workspace";
    if (view === "activity") return "Activity log";
    if (view === "migrations" && parseMigrationsRoute(search).kind === "list") return "Import";
    return undefined;
  }, [search, view]);

  const descriptionOverride = view === "setup-check" ? currentSection.description : undefined;

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(
    () => [
      { label: "Settings", href: "/settings" },
      { label: currentSection.label, href: currentSection.href },
    ],
    [currentSection.href, currentSection.label],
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
