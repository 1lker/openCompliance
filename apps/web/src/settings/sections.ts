import type { IconName } from "@astryxdesign/core/Icon";
import type { WorkspaceAccess } from "../api";
import type { OcIconName } from "../ui/icons";
import { parseDrillPeekParam } from "../recovery/format";
import { workspaceHref } from "../routes/paths";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type SettingsSectionId =
  | "account"
  | "workspace"
  | "server-health"
  | "audits"
  | "members"
  | "api-tokens"
  | "ai-assistants"
  | "notifications"
  | "program-scope"
  | "responsibilities"
  | "evidence-retention"
  | "activity"
  | "company-profile"
  | "import";

export type SettingsSectionView = Extract<
  WorkspaceView,
  | "settings"
  | "setup-check"
  | "members"
  | "api-tokens"
  | "ai-assistants"
  | "notifications"
  | "program-scope"
  | "responsibilities"
  | "program-profile"
  | "evidence-retention"
  | "activity"
  | "migrations"
>;

/**
 * The three groups of the Settings dialog's list, split by short dividers: the workspace and who is in it, what the
 * program covers and who hears about it, and the records it keeps and the access tools have to it. Sections that open
 * as their own page sit apart at the foot of the list.
 */
export type SettingsSectionGroup = "workspace" | "program" | "data";

/** The groups in list order, with the name a screen reader announces for each (the list shows no group titles). */
export const SETTINGS_GROUPS: readonly { readonly id: SettingsSectionGroup; readonly label: string }[] = [
  { id: "workspace", label: "Workspace and members" },
  { id: "program", label: "Program" },
  { id: "data", label: "Records and access" },
];

export type SettingsSection = {
  readonly id: SettingsSectionId;
  readonly label: string;
  readonly view: SettingsSectionView;
  readonly group: SettingsSectionGroup;
  /** The section's icon in the dialog's list. */
  readonly icon: IconName | OcIconName;
  /**
   * The section is a working register or a multi-step flow, not a setting: it opens as its own page, and the dialog
   * lists it at the foot of the section list as a link that leaves the dialog. The Activity log (filters, a pager, and
   * a peek that steps through events) and Import (a multi-step form and wide report tables) need the page's full width.
   */
  readonly opensAsPage?: true;
  readonly href: string;
};

const SECTION_DEFINITIONS: readonly Omit<SettingsSection, "href">[] = [
  { id: "workspace", label: "Workspace", view: "setup-check", group: "workspace", icon: "oc:workspace" },
  { id: "members", label: "Members", view: "members", group: "workspace", icon: "oc:members" },
  { id: "server-health", label: "Server health", view: "setup-check", group: "workspace", icon: "oc:statusOn" },
  { id: "program-scope", label: "Program scope", view: "program-scope", group: "program", icon: "oc:programScope" },
  { id: "responsibilities", label: "Responsibilities", view: "responsibilities", group: "program", icon: "oc:members" },
  { id: "audits", label: "Audits", view: "setup-check", group: "program", icon: "oc:audits" },
  { id: "notifications", label: "Notifications", view: "notifications", group: "program", icon: "oc:notifications" },
  {
    id: "evidence-retention",
    label: "Evidence retention",
    view: "evidence-retention",
    group: "data",
    icon: "oc:evidenceRetention",
  },
  { id: "api-tokens", label: "API tokens", view: "api-tokens", group: "data", icon: "oc:apiTokens" },
  { id: "ai-assistants", label: "AI assistants", view: "ai-assistants", group: "data", icon: "oc:aiAssistants" },
  {
    id: "company-profile",
    label: "Company profile",
    view: "program-profile",
    group: "program",
    icon: "oc:workspace",
    opensAsPage: true,
  },
  { id: "account", label: "Account", view: "settings", group: "workspace", icon: "oc:settings" },
  { id: "import", label: "Import", view: "migrations", group: "data", icon: "upload", opensAsPage: true },
  { id: "activity", label: "Activity log", view: "activity", group: "data", icon: "oc:activityLog", opensAsPage: true },
];

/** Canonical Settings sections in the dialog's list order, resolving paths through `workspaceHref`. */
export const SETTINGS_SECTIONS: readonly SettingsSection[] = SECTION_DEFINITIONS.map((section) => ({
  ...section,
  href: section.id === "account" || (section.view === "setup-check" && section.id !== "workspace")
    ? workspaceHref(section.view, { section: section.id })
    : workspaceHref(section.view),
}));

export function isAccountSection(search: string) {
  return new URLSearchParams(search).get("section") === "account";
}

const SETTINGS_PATH = workspaceHref("settings");

/** Older drill links name only the peek on the Workspace route. */
export function workspaceSectionId(search: string) {
  const params = new URLSearchParams(search);
  if (parseDrillPeekParam(params.get("peek"))) return "server-health";
  const section = params.get("section");
  return section === "server-health" || section === "audits" ? section : "workspace";
}

/** True when `view` is one of the sections hosted inside Settings. */
export function isSettingsView(view: string | undefined): view is SettingsSectionView {
  return view !== undefined && SETTINGS_SECTIONS.some((section) => section.view === view);
}

/** Returns the Settings section definition for a hosted Settings view. */
export function settingsSectionForView(view: SettingsSectionView, search = ""): SettingsSection {
  const id = view === "setup-check" ? workspaceSectionId(search) : undefined;
  const section = SETTINGS_SECTIONS.find((item) => item.view === view && (!id || item.id === id));
  if (!section) {
    throw new Error(`Unknown settings view: ${view}`);
  }
  return section;
}

/** Settings sections the signed-in member's role and capabilities allow opening. */
export function visibleSettingsSections(access: WorkspaceAccess): readonly SettingsSection[] {
  return SETTINGS_SECTIONS.filter((section) => !isRoleRestricted(access, section.view));
}

/** First Settings section the signed-in member may open, or undefined when none is allowed. */
export function firstAllowedSettingsSection(access: WorkspaceAccess): SettingsSection | undefined {
  return visibleSettingsSections(access)[0];
}

/** Canonical href of the first Settings section the signed-in member may open, or undefined. */
export function firstAllowedSettingsHref(access: WorkspaceAccess): string | undefined {
  return firstAllowedSettingsSection(access)?.href;
}

const PAGE_SECTION_PATHS: ReadonlySet<string> = new Set(
  SETTINGS_SECTIONS.filter((section) => section.opensAsPage).map((section) => section.href),
);

/** True when `view` is `/settings` or a section that opens in the Settings dialog (not one that opens as a page). */
export function isSettingsDialogView(view: string | undefined): view is SettingsSectionView | "settings" {
  if (view === "settings") return true;
  return isSettingsView(view) && !settingsSectionForView(view).opensAsPage;
}

/** True when `pathname` is `/settings` or a section that opens in the Settings dialog. */
export function isSettingsDialogPath(pathname: string): boolean {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  if (PAGE_SECTION_PATHS.has(path)) return false;
  return path === SETTINGS_PATH || path.startsWith(`${SETTINGS_PATH}/`);
}

/** Whether a path is Settings' own address, which names no section (the Settings item links there). */
export function isSettingsRootPath(pathname: string): boolean {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  return path === SETTINGS_PATH;
}
