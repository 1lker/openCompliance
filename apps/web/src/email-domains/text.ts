import { connectorCount, connectorText } from "../connectors/connectorText";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import type { EmailDomains } from "./transport";

export function dnssecText(status: string): string {
  switch (status) {
    case "validated": return connectorText("providers.emailDomains.validated");
    case "not_signed": return connectorText("providers.emailDomains.notSigned");
    default: return connectorText("providers.emailDomains.notDeterminable");
  }
}

/** Capitalises the default resolver description to match the rest of the facts strip. */
export function resolverLabel(resolver: string): string {
  if (resolver === "the system resolver") return connectorText("providers.emailDomains.systemResolver");
  if (resolver.startsWith("no resolver")) return `No${resolver.slice(2)}`;
  return resolver;
}

/** The connection's health: nothing listed is not connected; a listed domain is connected, and a run that read part of its records needs attention. */
export function emailDomainsHealth(state: EmailDomains): ConnectionHealthState {
  if (state.domains.length === 0) return "not_configured";
  if (!state.lastRun) return "configured";
  return state.lastRun.complete ? "verified" : "degraded";
}

/** How many domains are listed and what their latest results found. */
export function emailDomainsSummary(state: EmailDomains): string {
  if (state.domains.length === 0) return connectorText("providers.emailDomains.noDomainIsListedYet");
  const results = state.domains.flatMap((domain) => domain.results);
  const failed = results.filter((result) => result.outcome === "failed").length;
  const insufficient = results.filter((result) => result.outcome === "insufficient_evidence").length;
  const domains = connectorText("providers.emailDomains.domainsCount", { count: state.domains.length, amount: connectorCount(state.domains.length) });
  if (results.length === 0) return connectorText("providers.emailDomains.notCheckedYet3", { v0: domains });
  // A count of zero is no fact: only what was found is named (`1 domain, 3 failed`).
  return [
    domains,
    failed > 0 ? connectorText("providers.common.failed2", { v0: connectorCount(failed) }) : undefined,
    insufficient > 0 ? connectorText("providers.common.insufficient", { v0: connectorCount(insufficient) }) : undefined,
  ].filter(Boolean).join(", ");
}
