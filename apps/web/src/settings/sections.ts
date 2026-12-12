import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

export type SettingsSectionId =
  | "workspace"
  | "members"
  | "api-tokens"
  | "notifications"
  | "program-scope"
  | "evidence-retention"
  | "activity"
  | "import";

export type SettingsSectionView = Extract<
  WorkspaceView,
  | "setup-check"
  | "members"
  | "api-tokens"
  | "notifications"
  | "program-scope"
  | "evidence-retention"
  | "activity"
  | "migrations"
>;

/**
 * The three groups of the Settings dialog's list, in the order claude.ai groups its own Settings: who the workspace
 * is and who is in it, how the product behaves, and the tools and data around it.
 */
export type SettingsSectionGroup = "workspace" | "behaviour" | "tools";

export const SETTINGS_GROUP_ORDER: readonly SettingsSectionGroup[] = ["workspace", "behaviour", "tools"];

export type SettingsSection = {
  readonly id: SettingsSectionId;
  readonly label: string;
  readonly view: SettingsSectionView;
  readonly group: SettingsSectionGroup;
  readonly href: string;
};

const SECTION_DEFINITIONS: readonly Omit<SettingsSection, "href">[] = [
  { id: "workspace", label: "Workspace", view: "setup-check", group: "workspace" },
  { id: "members", label: "Members", view: "members", group: "workspace" },
  { id: "notifications", label: "Notifications", view: "notifications", group: "behaviour" },
  { id: "program-scope", label: "Program scope", view: "program-scope", group: "behaviour" },
  { id: "evidence-retention", label: "Evidence retention", view: "evidence-retention", group: "behaviour" },
  { id: "api-tokens", label: "API tokens", view: "api-tokens", group: "tools" },
  { id: "import", label: "Import", view: "migrations", group: "tools" },
  { id: "activity", label: "Activity log", view: "activity", group: "tools" },
];

/** Canonical Settings sections in the dialog's list order, resolving paths through `workspaceHref`. */
export const SETTINGS_SECTIONS: readonly SettingsSection[] = SECTION_DEFINITIONS.map((section) => ({
  ...section,
  href: workspaceHref(section.view),
}));

const SETTINGS_PATH = workspaceHref("settings");

const SECTION_BY_VIEW: ReadonlyMap<string, SettingsSection> = new Map(
  SETTINGS_SECTIONS.map((section) => [section.view, section]),
);

/** True when `view` is one of the 8 sections hosted inside Settings. */
export function isSettingsView(view: string | undefined): view is SettingsSectionView {
  return view !== undefined && SECTION_BY_VIEW.has(view);
}

/** Returns the Settings section definition for a hosted Settings view. */
export function settingsSectionForView(view: SettingsSectionView): SettingsSection {
  const section = SECTION_BY_VIEW.get(view);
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

/** True when `pathname` is `/settings` or one of its sections, which open as the Settings dialog. */
export function isSettingsPath(pathname: string): boolean {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  return path === SETTINGS_PATH || path.startsWith(`${SETTINGS_PATH}/`);
}
