import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";

export type ConnectorCoverage = components["schemas"]["ConnectorCoverageView"];
export type CoverageConnector = components["schemas"]["ConnectorCoverageViewConnector"];
export type CoverageConnectorState = components["schemas"]["ConnectorCoverageViewState"];
export type CoverageFramework = components["schemas"]["ConnectorCoverageViewFramework"];
export type CoverageRequirement = components["schemas"]["ConnectorCoverageViewRequirement"];
export type CoverageTest = components["schemas"]["ConnectorCoverageViewTest"];

const coveragePath = "/api/connector-coverage";

export async function readConnectorCoverage(access: WorkspaceAccess, signal: AbortSignal): Promise<ConnectorCoverage> {
  const payload = await requestControlPayload(coveragePath, access, { signal: withRequestTimeout(signal) });
  if (!Array.isArray(payload.frameworks) || !Array.isArray(payload.connectors)) {
    throw new Error("Invalid connector coverage");
  }
  return payload as ConnectorCoverage;
}
