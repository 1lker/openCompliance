import { i18n } from "../i18n";
import { connectorText } from "../connectors/connectorText";
import type {
  GoogleAdministratorRoles,
  GoogleNewAdministratorCause,
  GoogleRosterDecisionRecord,
  GoogleRosterDifferenceKind,
  GoogleRosterDifferenceView,
  GoogleRosterEntryState,
} from "./types";

export const DIFFERENCE_LABELS: Record<GoogleRosterDifferenceKind, string> = {
  get new() { return connectorText("providers.googleWorkspace.newAdministratorNotYetInRoster"); },
  get removed() { return connectorText("providers.googleWorkspace.removed"); },
  get unexpected() { return connectorText("providers.googleWorkspace.unexpected"); },
};

const DIFFERENCE_DESCRIPTIONS: Record<Exclude<GoogleRosterDifferenceKind, "new">, string> = {
  get removed() { return connectorText("providers.googleWorkspace.inTheRosterButNoLongerHoldsAn"); },
  get unexpected() { return connectorText("providers.googleWorkspace.wasAlreadyAnAdministratorWhenThisInstallFirst"); },
};

const NEW_CAUSE_DESCRIPTIONS: Record<GoogleNewAdministratorCause, string> = {
  get became_administrator() { return connectorText("providers.googleWorkspace.becameAnAdministratorAfterTheRosterWasSet"); },
  get roles_changed() { return connectorText("providers.googleWorkspace.holdsARoleItDidNotHoldWhen"); },
  get returned() { return connectorText("providers.googleWorkspace.stoppedBeingAnAdministratorAfterItWasExcluded"); },
  get found_at_upgrade() { return connectorText("providers.googleWorkspace.notInTheListTheUpgradeStartedThe"); },
};

/** One sentence on why the server reports this difference. */
export function differenceDescription(difference: Pick<GoogleRosterDifferenceView, "kind" | "cause">): string {
  return difference.kind === "new"
    ? NEW_CAUSE_DESCRIPTIONS[difference.cause ?? "became_administrator"]
    : DIFFERENCE_DESCRIPTIONS[difference.kind];
}

export const RECORDED_DECISION_LABELS: Record<GoogleRosterDecisionRecord, string> = {
  get added() { return connectorText("providers.common.addedToTheRoster"); },
  get removed() { return connectorText("providers.common.removedFromTheRoster"); },
  get excluded() { return connectorText("providers.common.excluded22"); },
  get returned() { return connectorText("providers.googleWorkspace.returnedToTheRoster"); },
};

export const ENTRY_STATE_LABELS: Record<GoogleRosterEntryState, string> = {
  get expected() { return connectorText("providers.common.checked"); },
  get excluded() { return connectorText("providers.common.excluded22"); },
  get removed() { return connectorText("providers.googleWorkspace.removed"); },
};

/** The roles role assignments give an administrator, in words. */
export function administratorRoles(roles: GoogleAdministratorRoles): string {
  const held = [
    roles.superAdmin ? connectorText("providers.googleWorkspace.superAdmin") : null,
    roles.delegated ? connectorText("providers.googleWorkspace.delegatedAdmin") : null,
  ].filter((role): role is string => role !== null);
  if (held.length === 0) return connectorText("providers.googleWorkspace.noAdministratorRole");
  const named = new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(held);
  return roles.viaGroup ? connectorText("providers.googleWorkspace.throughAGroup3", { v0: named }) : named;
}
