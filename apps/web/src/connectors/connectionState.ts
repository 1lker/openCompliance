import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import type { Connector, HealthReason, SecretProblem } from "./transport";
import type { ConnectorRow } from "./useConnectorRows";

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
  missing_permission: { failing: "Access refused or revoked", degraded: "A permission is missing" },
  source_unavailable: { failing: "Source unreachable", degraded: "Source unreachable" },
  rate_limit: { failing: "Rate limited", degraded: "Rate limited" },
  pagination_gap: { failing: "Incomplete listing", degraded: "Incomplete listing" },
  out_of_licence: { failing: "Outside the licence", degraded: "Outside the licence" },
  unconfirmed_roster: { failing: "Roster not confirmed", degraded: "Roster not confirmed" },
  setting_not_set: { failing: "A test setting is not set", degraded: "A test setting is not set" },
  overlapping_settings: { failing: "Test settings overlap", degraded: "Test settings overlap" },
};

/** What a verified connection says when its last run read only part of its source. */
export const LAST_RUN_INCOMPLETE = "Last run incomplete";

/** Why the secret the connector signs in with cannot serve it: the server reports this in place of a reason. */
const secretProblemTexts: Record<SecretProblem, string> = {
  unreadable: "The secret file cannot be read.",
  refused: "The secret reference is not a regular file inside the secret directory.",
  invalid_key: "The secret file holds no valid private key.",
};

/**
 * The four states of a connection, in the same words wherever the inventory reports it (Connectors, and the
 * GitHub and Google Workspace pages):
 * - not connected: nobody set it up, or an operator disconnected it;
 * - connected and not checked yet: its settings are present and no validation or run has reached the source;
 * - connected and verified: the latest validation or run reached the source;
 * - needs attention: the latest attempt was refused, unreachable or partial, with the provider's reason category.
 */
export function connectionState({
  collection,
  health,
  healthReason,
  lastRunCoverage,
  secretProblem,
}: Connector): ConnectionState {
  switch (collection) {
    case "not_configured":
      return { state: "not_configured" };
    case "disconnected":
      return { state: "not_configured", detail: "Disconnected" };
    case "connected":
      if (secretProblem && health !== "disconnected") {
        return { state: "failing", detail: secretProblemTexts[secretProblem] };
      }
      switch (health) {
        case "disconnected":
          return { state: "not_configured", detail: "Disconnected" };
        case "unchecked":
          return { state: "configured", detail: "Not checked yet" };
        case "healthy":
          return { state: "verified", detail: lastRunCoverage === "incomplete" ? LAST_RUN_INCOMPLETE : "Verified" };
        case "degraded":
          return { state: "degraded", detail: healthReason ? reasonDetails[healthReason].degraded : "Partial read" };
        case "failing":
          return { state: "failing", detail: healthReason ? reasonDetails[healthReason].failing : "Credentials refused" };
      }
  }
}

/**
 * Single health state for a Connectors row, shared by the Health column, pin order, and Status
 * filter so secret problems, disconnected inventory states, and revoked own-read connections never
 * disagree across the table.
 */
export function connectorRowHealth(row: ConnectorRow): ConnectorRowHealth {
  if (row.kind === "not_enabled") return "not_configured";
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
export function needsAttention(row: ConnectorRow): boolean {
  const health = connectorRowHealth(row);
  return health === "failing" || health === "degraded" || health === "revoked" || health === "failed"
    || (row.kind === "inventory" && lastRunIncomplete(row.connector));
}
