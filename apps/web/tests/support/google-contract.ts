import { readFileSync } from "node:fs";
import type { ConnectorHealth } from "../../src/api";
import type { NarrowedGoogleRecordedRun } from "../../src/google-workspace/types";

type SchemaProperties = { properties: Record<string, { enum?: string[] }> };

const openApi = JSON.parse(
  readFileSync(new URL("../../openapi.json", import.meta.url), "utf8"),
) as { components: { schemas: Record<string, SchemaProperties & { enum?: string[] }> } };

/** The reply of `GET /api/connectors/google-workspace/latest`: one property per contract property. */
export function googleLatestReply(latest: NarrowedGoogleRecordedRun | null, health: ConnectorHealth) {
  return { latest, health, refusals: [] };
}

/** The property names the API contract declares for a schema, from the committed OpenAPI document. */
export function contractProperties(schema: string): string[] {
  return Object.keys(openApi.components.schemas[schema]?.properties ?? {}).sort();
}

/** The values the API contract allows for an enum schema. */
export function contractValues(schema: string): string[] {
  return [...(openApi.components.schemas[schema]?.enum ?? [])].sort();
}

type GoogleWorkspaceStatusReply = Record<string, unknown> & {
  health: ConnectorHealth;
  grant: Record<string, unknown> | null;
};

/** A reply of `GET /api/connectors/google-workspace/status`, unattended collection available and nothing stored yet. */
export function googleStatusReply(overrides: Partial<GoogleWorkspaceStatusReply> = {}): GoogleWorkspaceStatusReply {
  return {
    unattended: "available",
    requestedScopes: [
      "https://www.googleapis.com/auth/admin.directory.user.readonly",
      "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
      "https://www.googleapis.com/auth/admin.directory.group.member.readonly",
      "https://www.googleapis.com/auth/cloud-identity.policies.readonly",
      "https://www.googleapis.com/auth/admin.directory.orgunit.readonly",
      "https://www.googleapis.com/auth/chrome.management.policy.readonly",
      "https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly",
      "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly",
      "https://www.googleapis.com/auth/chrome.management.reports.readonly",
    ],
    grant: null,
    missingScopes: [],
    runRequested: false,
    health: "verified",
    schedule: null,
    roster: { entries: [], differences: [], seededAt: null, discoveredAt: null },
    ...overrides,
  };
}
