import type { GoogleAdministratorRoles, GoogleRosterDifferenceKind, GoogleRosterEntryState } from "./types";

export const DIFFERENCE_LABELS: Record<GoogleRosterDifferenceKind, string> = {
  new: "New administrator, not yet in roster",
  removed: "Removed",
  unexpected: "Unexpected",
};

export const DIFFERENCE_DESCRIPTIONS: Record<GoogleRosterDifferenceKind, string> = {
  new: "Became an administrator after the roster was set up.",
  removed: "In the roster but no longer holds an administrator role.",
  unexpected: "Was already an administrator when this install first read the roles, but is not in the roster.",
};

/** Shown with a difference whose account was excluded for fewer roles than it holds now. */
export const ROLE_CHANGED = "Role changed since it was excluded";

export const ENTRY_STATE_LABELS: Record<GoogleRosterEntryState, string> = {
  expected: "Checked",
  excluded: "Excluded",
  removed: "Removed",
};

/** The roles role assignments give an administrator, in words. */
export function administratorRoles(roles: GoogleAdministratorRoles): string {
  const held = [
    roles.superAdmin ? "Super admin" : null,
    roles.delegated ? "Delegated admin" : null,
  ].filter((role): role is string => role !== null);
  if (held.length === 0) return "No administrator role";
  const named = held.join(" and ");
  return roles.viaGroup ? `${named}, through a group` : named;
}
