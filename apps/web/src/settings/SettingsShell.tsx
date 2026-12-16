import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { parseMigrationsRoute } from "../migrations/route";
import { viewSearchForLocation, workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { SettingsDialog } from "../ui/SettingsDialog";
import { startHref } from "../workspace-nav";
import { readPageBehind } from "./pageBehind";
import { StartPageBehind } from "./StartPageBehind";
import {
  isAccountSection,
  SETTINGS_GROUPS,
  settingsSectionForView,
  visibleSettingsSections,
  type SettingsSectionView,
} from "./sections";

export type SettingsShellProps = {
  /** The Settings section on show, or `"settings"` while `/settings` resolves to the first one. */
  view: SettingsSectionView | "settings";
  children: ReactNode;
};

const NO_BREADCRUMBS = [] as const;

/** The sidebar's Settings item, or the header row's sidebar trigger while the sidebar is a closed sheet. */
function settingsItem(): HTMLElement | null {
  const href = workspaceHref("settings");
  const account = workspaceHref("settings", { section: "account" });
  const rail = document.querySelector<HTMLElement>(
<<<<<<< HEAD
    `nav[aria-label="Workspace navigation"] a.oc-sb-btn:is([href="${href}"], [href="${account}"])`,
=======
    `nav[data-oc-nav="rail"] a.oc-sb-btn[href="${workspaceHref("settings")}"]`,
>>>>>>> refs/pr/main
  );
  if (rail && rail.getClientRects().length > 0) return rail;
  return document.querySelector<HTMLElement>(".oc-inset-header button.oc-sb-trigger");
}

/**
 * Settings opens as a dialog over the page the person was on (IAN-897). Every `/settings/<section>` address
 * stays a route, so its access check, session read and Back/Forward history are the ones the sections always had;
 * the page it opened over is drawn behind it, and closing returns to that page and its address. An address loaded
 * directly opens over the member's start page, live behind it, and closes to that page.
 *
 * - The pane hosts the section's own `Page` as a settings page with the section's name as its title and no
 *   breadcrumbs (the dialog says Settings, the list says which section).
 * - Focus stays inside the dialog and goes back to the rail's Settings item when it closes.
 */
export default function SettingsShell({ view, children }: SettingsShellProps): ReactNode {
<<<<<<< HEAD
  const { access, search, publicDemo, onNavigateSearch } = useWorkspaceRoute();
  const currentSection = view === "settings" && !publicDemo && !isAccountSection(search) ? undefined : settingsSectionForView(view, search);
  // Keep the entire dialog in English when it hosts a section awaiting translation.
  const language = currentSection?.id === "account" ? undefined : "en";
  const { t } = useTranslation(undefined, { lng: language });
=======
  const { access, search, onNavigateSearch } = useWorkspaceRoute();
  const currentSection = view === "settings" && !isAccountSection(search) ? undefined : settingsSectionForView(view, search);
  const { t } = useTranslation();
>>>>>>> refs/pr/main
  const [behind] = useState(readPageBehind);
  const closing = useRef(false);

  const visibleSections = useMemo(() => {
    const sections = publicDemo ? [settingsSectionForView("settings")] : access ? visibleSettingsSections(access) : [];
    return sections.map((section) => ({ ...section, label: t(`settings.sections.${section.id}`) }));
  }, [access, publicDemo, t]);

  const title = visibleSections.find((section) => section.id === currentSection?.id)?.label;

  // Set once the reader asks to close, so focus goes back to the rail's Settings item when the dialog unmounts.
  const closeRequested = useRef(false);
  const close = useCallback(() => {
    if (closing.current) return;
    closing.current = true;
    closeRequested.current = true;
    const target = new URL(behind?.href ?? (access ? startHref(access) : "/"), window.location.origin);
    onNavigateSearch(viewSearchForLocation(target.pathname, target.search), { hash: target.hash || undefined });
    // A section with unsaved changes can hold the navigation (Keep editing); closing must work again after that.
    window.requestAnimationFrame(() => {
      closing.current = false;
    });
  }, [access, behind, onNavigateSearch]);

  useEffect(() => () => {
    if (!closeRequested.current) return;
    const restore = () => {
      if (document.activeElement && document.activeElement !== document.body) return;
      settingsItem()?.focus();
    };
    settingsItem()?.focus();
    window.requestAnimationFrame(restore);
  }, []);

  return (
    <SettingsDialog
      sections={visibleSections}
      groups={SETTINGS_GROUPS.map((id) => ({ id, label: t(`settings.groups.${id}`) }))}
      activeId={currentSection?.id}
      pageBehind={behind?.copy ?? null}
      liveBehind={!behind && access && !publicDemo ? <StartPageBehind access={access} /> : undefined}
      initialSheetLevel={behind?.openedAtList ? "list" : "section"}
      onClose={close}
    >
      <PageHostProvider pageType="settings" title={title} areaBreadcrumbs={NO_BREADCRUMBS} titleSize="section">
        {children}
      </PageHostProvider>
    </SettingsDialog>
  );
}

/**
 * A Settings section that opens as its own page (the Activity log, Import): a settings page titled with the section's
 * name, with `Settings / <Section>` breadcrumbs whose first step opens the Settings dialog over it. Import's new-import
 * flow and report keep their own titles.
 */
export function SettingsPageHost({ view, children }: { view: SettingsSectionView; children: ReactNode }): ReactNode {
  const { search } = useWorkspaceRoute();
  const { t } = useTranslation();
  const section = settingsSectionForView(view);
  const title = t(`settings.sections.${section.id}`);
  const isImportSubRoute = view === "migrations" && parseMigrationsRoute(search).kind !== "list";
  const breadcrumbs = useMemo(
    () => [
      { label: t("settings.title"), href: workspaceHref("settings") },
      { label: title, href: section.href },
    ],
    [section.href, title, t],
  );
  return (
    <PageHostProvider pageType="settings" title={isImportSubRoute ? undefined : title} areaBreadcrumbs={breadcrumbs}>
      {children}
    </PageHostProvider>
  );
}
