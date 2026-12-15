import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import type { EmailDomains } from "./transport";

export function dnssecText(status: string): string {
  switch (status) {
    case "validated": return "Validated";
    case "not_signed": return "Not signed";
    default: return "Not determinable";
  }
}

/** Capitalises the default resolver description to match the rest of the facts strip. */
export function resolverLabel(resolver: string): string {
  if (resolver === "the system resolver") return "System resolver";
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
  if (state.domains.length === 0) return "No domain is listed yet.";
  const results = state.domains.flatMap((domain) => domain.results);
  const failed = results.filter((result) => result.outcome === "failed").length;
  const insufficient = results.filter((result) => result.outcome === "insufficient_evidence").length;
  const domains = state.domains.length === 1 ? "1 domain" : `${state.domains.length} domains`;
  if (results.length === 0) return `${domains}, not checked yet`;
  return `${domains}, ${failed} failed, ${insufficient} insufficient evidence`;
}
