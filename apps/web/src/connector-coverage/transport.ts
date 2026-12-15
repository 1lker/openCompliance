import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";

export type ConnectorCoverage = components["schemas"]["ConnectorCoverageView"];
export type CoverageConnector = components["schemas"]["ConnectorCoverageViewConnector"];
export type CoverageConnectorState = components["schemas"]["ConnectorCoverageViewState"];
export type CoverageFramework = components["schemas"]["ConnectorCoverageViewFramework"];
export type CoverageRequirement = components["schemas"]["ConnectorCoverageViewRequirement"];
export type CoverageScopeKind = components["schemas"]["ConnectorCoverageViewScopeKind"];
export type CoverageTest = components["schemas"]["ConnectorCoverageViewTest"];
export type CoverageUnreadScope = components["schemas"]["ConnectorCoverageViewUnreadScope"];

const coveragePath = "/api/connector-coverage";

function normalizeConnector(connector: CoverageConnector): CoverageConnector {
  return {
    ...connector,
    tests: connector.tests.map((test) => ({
      ...test,
      unreadScopes: Array.isArray(test.unreadScopes) ? test.unreadScopes : [],
    })),
  };
}

export async function readConnectorCoverage(access: WorkspaceAccess, signal: AbortSignal): Promise<ConnectorCoverage> {
  const payload = await requestControlPayload(coveragePath, access, { signal: withRequestTimeout(signal) });
  if (!Array.isArray(payload.frameworks) || !Array.isArray(payload.connectors)) {
    throw new Error("Invalid connector coverage");
  }
  const view = payload as ConnectorCoverage;
  return {
    ...view,
    connectors: view.connectors.map(normalizeConnector),
  };
}
