import type { GoogleAdministrator, GoogleRosterDifferenceKind } from "./types";

export const DIFFERENCE_LABELS: Record<GoogleRosterDifferenceKind, string> = {
  new: "New administrator, not yet in roster",
  removed: "Removed",
  unexpected: "Unexpected",
};

export const DIFFERENCE_DESCRIPTIONS: Record<GoogleRosterDifferenceKind, string> = {
  new: "Became an administrator after the roster was first discovered.",
  removed: "In the roster but no longer holds an administrator role.",
  unexpected: "Was already an administrator when the roster was first discovered, but is not in it.",
};

/** The roles role assignments give an administrator, in words. */
export function administratorRoles(administrator: GoogleAdministrator): string {
  const roles = [
    administrator.superAdmin ? "Super admin" : null,
    administrator.delegated ? "Delegated admin" : null,
  ].filter((role): role is string => role !== null);
  const held = roles.length > 0 ? roles.join(" and ") : "Administrator";
  return administrator.viaGroup ? `${held}, through a group` : held;
}
