import type {
  GoogleAdministratorRoles,
  GoogleNewAdministratorCause,
  GoogleRosterDecisionRecord,
  GoogleRosterDifferenceKind,
  GoogleRosterDifferenceView,
  GoogleRosterEntryState,
} from "./types";

export const DIFFERENCE_LABELS: Record<GoogleRosterDifferenceKind, string> = {
  new: "New administrator, not yet in roster",
  removed: "Removed",
  unexpected: "Unexpected",
};

const DIFFERENCE_DESCRIPTIONS: Record<Exclude<GoogleRosterDifferenceKind, "new">, string> = {
  removed: "In the roster but no longer holds an administrator role.",
  unexpected: "Was already an administrator when this install first read the roles, but is not in the roster.",
};

const NEW_CAUSE_DESCRIPTIONS: Record<GoogleNewAdministratorCause, string> = {
  became_administrator: "Became an administrator after the roster was set up.",
  roles_changed: "Holds a role it did not hold when it was excluded.",
  returned: "Stopped being an administrator after it was excluded or removed, and is one again.",
  found_at_upgrade: "Not in the list the upgrade started the roster from.",
};

/** One sentence on why the server reports this difference. */
export function differenceDescription(difference: Pick<GoogleRosterDifferenceView, "kind" | "cause">): string {
  return difference.kind === "new"
    ? NEW_CAUSE_DESCRIPTIONS[difference.cause ?? "became_administrator"]
    : DIFFERENCE_DESCRIPTIONS[difference.kind];
}

/** Shown with a difference whose account was excluded for fewer roles than it holds now. */
export const ROLE_CHANGED = "Role changed since it was excluded";
/** Shown with a difference whose account left the administrators and came back after an exclusion. */
export const EXCLUDED_EARLIER = "Excluded earlier";

export const RECORDED_DECISION_LABELS: Record<GoogleRosterDecisionRecord, string> = {
  added: "Added to the roster",
  removed: "Removed from the roster",
  excluded: "Excluded",
  returned: "Returned to the roster",
};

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
