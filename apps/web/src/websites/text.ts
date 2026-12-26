import { connectorCount, connectorText } from "../connectors/connectorText";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import type { Websites } from "./transport";

/** The connection's health: nothing listed is not connected; a run that could not read a website needs attention. */
export function websitesHealth(state: Websites): ConnectionHealthState {
  if (state.websites.length === 0) return "not_configured";
  if (!state.lastRun) return "configured";
  return state.lastRun.complete ? "verified" : "degraded";
}

/** How many websites are listed and what their latest results found. */
export function websitesSummary(state: Websites): string {
  if (state.websites.length === 0) return connectorText("providers.websites.noWebsiteIsListedYet");
  const results = state.websites.flatMap((website) => website.results);
  const failed = results.filter((result) => result.outcome === "failed").length;
  const insufficient = results.filter((result) => result.outcome === "insufficient_evidence").length;
  const websites = connectorText("providers.websites.websitesCount", { count: state.websites.length, amount: connectorCount(state.websites.length) });
  if (results.length === 0) return connectorText("providers.emailDomains.notCheckedYet3", { v0: websites });
  // A count of zero is no fact: only what was found is named (`1 website, 3 failed`).
  return [
    websites,
    failed > 0 ? connectorText("providers.common.failed2", { v0: connectorCount(failed) }) : undefined,
    insufficient > 0 ? connectorText("providers.common.insufficient", { v0: connectorCount(insufficient) }) : undefined,
  ].filter(Boolean).join(", ");
}
