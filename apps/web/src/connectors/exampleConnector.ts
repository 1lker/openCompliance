import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { isUnreadTarget } from "../test-catalog/display";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { loadInventory, type Connector, type ConnectorHealth, type ConnectorProvider } from "./transport";
import { testCatalogKey } from "../test-catalog/queries";

/**
 * The example workspace holds no connector credentials, so its server answers every connector as connected to a
 * synthetic account, with synthetic runs and results. A connector's own screen, which reads the provider itself,
 * would still say it is not connected; these reads show it the way the inventory and the test catalog do.
 */
export const exampleConnectorKeys = {
  inventory: (access: WorkspaceAccess) => ["example-connector-inventory", ...sessionScopeKey(access)] as const,
  tests: testCatalogKey,
};

export function exampleInventoryQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: exampleConnectorKeys.inventory(access),
    queryFn: ({ signal }): Promise<Connector[]> => loadInventory(access, withRequestTimeout(signal)),
    enabled,
  });
}

export function exampleTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: exampleConnectorKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, withRequestTimeout(signal)),
    enabled,
  });
}

/** The connector's built-in tests, in catalog order. */
export function testsOf(entries: readonly TestCatalogEntry[] | undefined, provider: ConnectorProvider) {
  return (entries ?? []).filter((entry) => entry.provider === provider);
}

/** When any of these tests last ran, or null before the first run. */
export function latestCheckedAt(entries: readonly TestCatalogEntry[]): string | null {
  return entries
    .flatMap((entry) => entry.scopes.filter((scope) => !isUnreadTarget(scope)).map((scope) => scope.checkedAt))
    .sort()
    .at(-1) ?? null;
}

/** The inventory's health, drawn as connection health. */
export const INVENTORY_HEALTH: Record<ConnectorHealth, ConnectionHealthState> = {
  unchecked: "configured",
  healthy: "verified",
  degraded: "degraded",
  failing: "failing",
  disconnected: "not_configured",
};
