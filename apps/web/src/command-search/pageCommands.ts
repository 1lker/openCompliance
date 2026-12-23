import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { isSettingsView, settingsSectionForView, visibleSettingsSections } from "../settings/sections";
import { followRailHref, type ShellCommand } from "../ui/CommandMenu";
import { innerPages, viewLabel, views, type ResolvedNavGroup, type View } from "../workspace-nav";

/**
 * The pages behind the sidebar's own: each section of Settings, and the pages inside an area the sidebar shows, such as
 * Questionnaires under Audits. They are found by typing, so the menu still opens short.
 */
export function usePageCommands(
  access: WorkspaceAccess | undefined,
  view: View | undefined,
  search: string,
  navGroups: readonly ResolvedNavGroup[],
): readonly ShellCommand[] {
  const { t } = useTranslation("shell-home");
  const { t: common } = useTranslation();
  return useMemo(() => {
    if (!access || access.workspaceId === "demo") return [];
    const currentSection = isSettingsView(view) ? settingsSectionForView(view, search).id : undefined;
    const current = t("shell.currentPage");
    return [
      ...innerPages(access, navGroups).map(({ key, area }) => ({
        id: `go:${key}`,
        label: viewLabel(key, access),
        group: t("shell.goTo"),
        icon: area.icon,
        keywords: [area.label],
        hint: key === view ? current : undefined,
        isTypedOnly: true,
        run: () => followRailHref(views[key].href),
      })),
      ...visibleSettingsSections(access).map((section) => ({
        id: `go:settings:${section.id}`,
        label: common(`settings.sections.${section.id}`),
        group: t("nav.settings"),
        icon: section.icon,
        hint: section.id === currentSection ? current : undefined,
        isTypedOnly: true,
        run: () => followRailHref(section.href),
      })),
    ];
  }, [access, view, search, navGroups, t, common]);
}
