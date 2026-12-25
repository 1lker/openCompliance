import { connectorText } from "./connectorText";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import type { Connector, HealthReason, SecretProblem } from "./transport";
import type { ConnectorListRow } from "./useConnectorRows";

/** A connection's state as one status and, where one applies, the supporting phrase that says which state it is. */
export type ConnectionState = { state: ConnectionHealthState; detail?: string };

/** Health state of one Connectors row, shared by the Health column, pin order, and Status filter. */
export type ConnectorRowHealth = ConnectionHealthState | "loading" | "failed";

/**
 * The supporting phrase of each reason category a provider can report. A credential or grant that was refused
 * is a failing connection with a permission reason (GitHub refuses a removed installation the same way), so it
 * reads as refused there and as one missing permission when the rest of the source was read.
 */
const reasonDetails: Record<HealthReason, { failing: string; degraded: string }> = {
  missing_permission: { get failing() { return connectorText("connectors.accessRefusedOrRevoked"); }, get degraded() { return connectorText("connectors.aPermissionIsMissing"); } },
  source_unavailable: { get failing() { return connectorText("connectors.sourceUnreachable"); }, get degraded() { return connectorText("connectors.sourceUnreachable"); } },
  credential_refused: { get failing() { return connectorText("connectors.credentialsRefused"); }, get degraded() { return connectorText("connectors.credentialsRefused"); } },
  rate_limit: { get failing() { return connectorText("connectors.rateLimited"); }, get degraded() { return connectorText("connectors.rateLimited"); } },
  pagination_gap: { get failing() { return connectorText("connectors.incompleteListing"); }, get degraded() { return connectorText("connectors.incompleteListing"); } },
  out_of_licence: { get failing() { return connectorText("connectors.outsideTheLicence"); }, get degraded() { return connectorText("connectors.outsideTheLicence"); } },
  unconfirmed_roster: { get failing() { return connectorText("connectors.rosterNotConfirmed"); }, get degraded() { return connectorText("connectors.rosterNotConfirmed"); } },
  setting_not_set: { get failing() { return connectorText("connectors.aTestSettingIsNotSet"); }, get degraded() { return connectorText("connectors.aTestSettingIsNotSet"); } },
  overlapping_settings: { get failing() { return connectorText("connectors.testSettingsOverlap"); }, get degraded() { return connectorText("connectors.testSettingsOverlap"); } },
  no_people_roster: { get failing() { return connectorText("connectors.noPeopleRoster"); }, get degraded() { return connectorText("connectors.noPeopleRoster"); } },
  not_stated: { get failing() { return connectorText("connectors.notStated"); }, get degraded() { return connectorText("connectors.notStated"); } },
  not_in_use: { get failing() { return connectorText("connectors.notInUse"); }, get degraded() { return connectorText("connectors.notInUse"); } },
  too_early: { get failing() { return connectorText("connectors.tooEarly"); }, get degraded() { return connectorText("connectors.tooEarly"); } },
  contradictory: { get failing() { return connectorText("connectors.contradictory"); }, get degraded() { return connectorText("connectors.contradictory"); } },
  everything_left_out: { get failing() { return connectorText("connectors.everythingLeftOut"); }, get degraded() { return connectorText("connectors.everythingLeftOut"); } },
};

/** Whether a read ended without an answer: the source could not be reached, or it refused the saved credentials. */
export function sourceNotRead(reasons: readonly string[]): boolean {
  return reasons.includes("source_unavailable") || reasons.includes("credential_refused");
}

/** Why the secret the connector signs in with cannot serve it: the server reports this in place of a reason. */
const secretProblemTexts: Record<SecretProblem, string> = {
  get unreadable() { return connectorText("connectors.theSecretFileCannotBeRead"); },
  get refused() { return connectorText("connectors.theSecretReferenceIsNotARegular"); },
  get invalid_key() { return connectorText("connectors.theSecretFileHoldsNoValidPrivate"); },
};

/**
 * The four states of a connection, in the same words wherever the inventory reports it (Connectors, and the
 * GitHub and Google Workspace pages):
 * - not connected: nobody set it up, or an operator disconnected it;
 * - not checked yet: its settings are present and no validation, consent or run has reached the source, so it is
 *   not called connected and is listed under Finish connecting. The inventory lists a connector whose settings are
 *   saved and whose own page still asks for a step (choosing the account, app or repositories it reads) as not
 *   collecting: that is this state too, with the phrase that the step is on its page;
 * - connected and verified: the latest validation or run reached the source;
 * - needs attention: the latest attempt was refused, unreachable or partial, with the provider's reason category.
 */
export function connectionState({
  collection,
  disconnected,
  health,
  healthReason,
  lastRunCoverage,
  secretProblem,
}: Connector): ConnectionState {
  switch (collection) {
    case "not_configured":
      // A disconnect that left no server settings behind (an HR provider whose settings were removed) answers
      // with the disconnection and this state: nothing is left to finish.
      if (disconnected) return { state: "not_configured" };
      // Otherwise the inventory lists it because its settings are saved: its page still asks for the account it reads.
      return { state: "configured", detail: connectorText("connectors.oneStepLeftOnItsPage") };
    case "disconnected":
      return { state: "not_configured", detail: connectorText("connectors.disconnected") };
    case "connected":
      if (secretProblem && health !== "disconnected") {
        return { state: "failing", detail: secretProblemTexts[secretProblem] };
      }
      switch (health) {
        case "disconnected":
          return { state: "not_configured", detail: connectorText("connectors.disconnected") };
        case "unchecked":
          // The status already reads "Not checked yet": no phrase repeats it.
          return { state: "configured" };
        case "healthy":
          return { state: "verified", detail: lastRunCoverage === "incomplete" ? connectorText("connectors.lastRunIncomplete") : connectorText("connectors.verified") };
        case "degraded":
          return { state: "degraded", detail: healthReason ? reasonDetails[healthReason].degraded : connectorText("connectors.partialRead") };
        case "failing":
          return { state: "failing", detail: healthReason ? reasonDetails[healthReason].failing : connectorText("connectors.credentialsRefused") };
      }
  }
}

/**
 * Single health state for a Connectors row, shared by the Health column, pin order, and Status
 * filter so secret problems, disconnected inventory states, and revoked own-read connections never
 * disagree across the table.
 */
export function connectorRowHealth(row: ConnectorListRow): ConnectorRowHealth {
  if (row.kind === "not_enabled") return "not_configured";
  // Task sync is connected once one of its providers is; it has no connection of its own to check.
  if (row.kind === "task_sync") return row.connected.length > 0 ? "verified" : "not_configured";
  if (row.kind === "file_import") {
    // A file-import source has no connection to check: it is in use once a file was imported, and listed with the
    // connected ones from then on; before a first import it is listed with the ones not connected. The row shows
    // "File import" in place of a health mark either way.
    if (row.read.status !== "ready") return row.read.status;
    return row.read.lastImportAt !== null ? "verified" : "not_configured";
  }
  if (row.kind === "inventory") return connectionState(row.connector).state;
  if (row.read.status === "loading") return "loading";
  if (row.read.status === "failed") return "failed";
  return row.read.connection.health;
}

/**
 * A connection that reached its source and whose last run read only part of it: still connected, with a run that left
 * evidence out, so it is listed with the connections that need attention. The row names this as its reason, so the
 * list and the row read the same rule.
 */
export function lastRunIncomplete(connector: Connector): boolean {
  return connectionState(connector).state === "verified" && connector.lastRunCoverage === "incomplete";
}

/**
 * A connection someone must look at: failing, degraded or revoked, one whose own read failed, or one whose last run was
 * incomplete. The Needs attention group and the Status filter of that name list the same rows.
 */
export function needsAttention(row: ConnectorListRow): boolean {
  const health = connectorRowHealth(row);
  return health === "failing" || health === "degraded" || health === "revoked" || health === "failed"
    || (row.kind === "inventory" && lastRunIncomplete(row.connector))
    || (row.kind === "not_enabled" && row.refusal !== undefined);
}
