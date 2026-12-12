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

export type SettingsSection = {
  readonly id: SettingsSectionId;
  readonly label: string;
  readonly view: SettingsSectionView;
  readonly href: string;
};

const SECTION_DEFINITIONS: readonly Omit<SettingsSection, "href">[] = [
  { id: "workspace", label: "Workspace", view: "setup-check" },
  { id: "members", label: "Members", view: "members" },
  { id: "api-tokens", label: "API tokens", view: "api-tokens" },
  { id: "notifications", label: "Notifications", view: "notifications" },
  { id: "program-scope", label: "Program scope", view: "program-scope" },
  { id: "evidence-retention", label: "Evidence retention", view: "evidence-retention" },
  { id: "activity", label: "Activity log", view: "activity" },
  { id: "import", label: "Import", view: "migrations" },
];

/** Canonical Settings sections in IAN-601 order, resolving paths through `workspaceHref`. */
export const SETTINGS_SECTIONS: readonly SettingsSection[] = SECTION_DEFINITIONS.map((section) => ({
  ...section,
  href: workspaceHref(section.view),
}));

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

/** True when this desktop Settings route renders the multi-section Settings inner sidebar. */
export function settingsRouteShowsInnerSidebar(
  view: SettingsSectionView | "settings",
  access: WorkspaceAccess | undefined,
): boolean {
  if (!access || isRoleRestricted(access, view)) return false;
  return visibleSettingsSections(access).length > 1;
}
