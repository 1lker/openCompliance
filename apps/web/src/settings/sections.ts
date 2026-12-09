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
  readonly description: string;
};

const SECTION_DEFINITIONS: readonly Omit<SettingsSection, "href">[] = [
  {
    id: "workspace",
    label: "Workspace",
    view: "setup-check",
    description: "Workspace identity, sign-in method, and live deployment checks.",
  },
  {
    id: "members",
    label: "Members",
    view: "members",
    description: "People who can sign in to this workspace, and their roles.",
  },
  {
    id: "api-tokens",
    label: "API tokens",
    view: "api-tokens",
    description: "Tokens that let scripts read status, push custom rule results or upload evidence.",
  },
  {
    id: "notifications",
    label: "Notifications",
    view: "notifications",
    description: "Email and webhook messages about due, overdue and failed work.",
  },
  {
    id: "program-scope",
    label: "Program scope",
    view: "program-scope",
    description: "The systems, entities and environments the program covers.",
  },
  {
    id: "evidence-retention",
    label: "Evidence retention",
    view: "evidence-retention",
    description: "Retention schedules, deletion previews, legal holds and verifiable tombstones.",
  },
  {
    id: "activity",
    label: "Activity log",
    view: "activity",
    description: "Who did what in this workspace, newest first.",
  },
  {
    id: "import",
    label: "Import",
    view: "migrations",
    description: "Rehearse and run imports from another compliance platform, and review past reports.",
  },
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
