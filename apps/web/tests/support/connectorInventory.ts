import type { Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type { components } from "../../src/generated/schema";

export type Connector = components["schemas"]["ConnectorInventoryItem"];

export const inventoryPath = "**/api/connectors/inventory";

export const disconnection: NonNullable<Connector["disconnected"]> = {
  at: "2026-12-03T09:10:00Z",
  by: { id: "priya-shah", displayName: "Priya Shah", active: true },
};

export function connector(provider: Connector["provider"], overrides: Partial<Connector> = {}): Connector {
  const github = provider === "github";
  return {
    provider,
    collection: "connected",
    health: "healthy",
    healthReason: null,
    resources: github ? ["example/dispatch"] : ["C0123abcd_customer_prod", "114509812345678901234"],
    resourceName: null,
    partLeftOut: false,
    secretReference: { source: "file", reference: "/run/secrets/connector_key" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: null,
    lastAttemptAt: "2026-12-03T06:00:00Z",
    lastCompleteRunAt: "2026-12-03T06:00:00Z",
    lastRunCoverage: "complete",
    nextRunAt: "2026-12-04T06:00:00Z",
    collectedResource: github ? { resource: "example/dispatch", selected: true } : null,
    secretProblem: null,
    actions: { changeScope: true, rotateSecret: true },
    ...overrides,
  };
}

export function disconnected(provider: Connector["provider"]): Connector {
  return connector(provider, {
    collection: "disconnected",
    health: "disconnected",
    nextRunAt: null,
    disconnected: disconnection,
    actions: { changeScope: false, rotateSecret: false },
  });
}

/** Serves the inventory and returns how many times it was read. */
export async function routeInventory(page: Page, access: WorkspaceAccess, connectors: () => Connector[]) {
  let reads = 0;
  await page.route(inventoryPath, (route) => {
    reads += 1;
    return route.fulfill({ json: { access, connectors: connectors() } });
  });
  return () => reads;
}
