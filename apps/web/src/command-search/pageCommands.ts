import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { isSettingsView, settingsSectionForView, visibleSettingsSections } from "../settings/sections";
import { followRailHref, type ShellCommand } from "../ui/CommandMenu";
import { innerPages, type ResolvedNavGroup, type View } from "../workspace-nav";

/**
 * The pages behind the sidebar's own: each section of Settings, and the pages inside an area the sidebar shows, such as
 * Questionnaires under Audits. They are found by typing, so the menu still opens short.
 */
export function usePageCommands(
  access: WorkspaceAccess | undefined,
  view: View | undefined,
  search: string,
  navGroups: readonly ResolvedNavGroup[],
  hiddenAreas: readonly string[] | undefined,
): readonly ShellCommand[] {
  const { t } = useTranslation("shell-home");
  const { t: common } = useTranslation();
  return useMemo(() => {
    if (!access || access.workspaceId === "demo") return [];
    const currentSection = isSettingsView(view) ? settingsSectionForView(view, search).id : undefined;
    const current = t("shell.currentPage");
    return [
      ...innerPages(access, navGroups, view, search, hiddenAreas).map(({ id, label, href, area, isCurrent }) => ({
        id: `go:${id}`,
        label,
        group: t("shell.goTo"),
        icon: area.icon,
        keywords: [area.label],
        hint: isCurrent ? current : undefined,
        isTypedOnly: true,
        run: () => followRailHref(href),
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
  }, [access, view, search, navGroups, hiddenAreas, t, common]);
}
