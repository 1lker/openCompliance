import { connectorText } from "../connectors/connectorText";
import type { ConnectorHealth } from "../connectors/transport";
import type { Coverage } from "../ui/status/CoverageText";
import type { RepositoryCoverage } from "./repositories";

export const coverageKinds: Record<RepositoryCoverage, Coverage> = {
  complete: "covered",
  incomplete: "partial",
  not_collected: "not_started",
  not_covered: "not_covered",
};

/** Why a repository's connection needs a look; a healthy or unread one says nothing. */
export function healthReason(health: ConnectorHealth | null): string | null {
  if (health === "degraded") return connectorText("providers.github.degradedRateLimitedOrPartial");
  if (health === "failing") return connectorText("providers.github.failingAccessRefusedOrUnreachable");
  return null;
}
