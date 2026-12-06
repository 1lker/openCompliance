import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import type { Connector, HealthReason } from "./transport";

/** A connection's state as one status and the one supporting phrase that says which state it is. */
export type ConnectionState = { state: ConnectionHealthState; detail: string };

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
};

/**
 * The four states of a connection, in the same words wherever the inventory reports it (Connectors, and the
 * GitHub and Google Workspace pages):
 * - not connected: nobody set it up, or an operator disconnected it;
 * - connected and not checked yet: its settings are present and no validation or run has reached the source;
 * - connected and verified: the latest validation or run reached the source;
 * - needs attention: the latest attempt was refused, unreachable or partial, with the provider's reason category.
 */
export function connectionState({ health, healthReason, lastRunCoverage }: Connector): ConnectionState {
  switch (health) {
    case "disconnected":
      return { state: "not_configured", detail: "Disconnected" };
    case "unchecked":
      return { state: "configured", detail: "Not checked yet" };
    case "healthy":
      return { state: "verified", detail: lastRunCoverage === "incomplete" ? "Last run incomplete" : "Verified" };
    case "degraded":
      return { state: "degraded", detail: healthReason ? reasonDetails[healthReason].degraded : "Partial read" };
    case "failing":
      return { state: "failing", detail: healthReason ? reasonDetails[healthReason].failing : "Credentials refused" };
  }
}
