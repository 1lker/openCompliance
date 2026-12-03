import { readFileSync } from "node:fs";
import type { ConnectorHealth } from "../../src/api";
import type { NarrowedGoogleRecordedRun } from "../../src/google-workspace/types";

type SchemaProperties = { properties: Record<string, { enum?: string[] }> };

const openApi = JSON.parse(
  readFileSync(new URL("../../openapi.json", import.meta.url), "utf8"),
) as { components: { schemas: Record<string, SchemaProperties & { enum?: string[] }> } };

/** The reply of `GET /api/connectors/google-workspace/latest`: one property per contract property. */
export function googleLatestReply(latest: NarrowedGoogleRecordedRun | null, health: ConnectorHealth) {
  return { latest, health };
}

/** The property names the API contract declares for a schema, from the committed OpenAPI document. */
export function contractProperties(schema: string): string[] {
  return Object.keys(openApi.components.schemas[schema]?.properties ?? {}).sort();
}

/** The values the API contract allows for an enum schema. */
export function contractValues(schema: string): string[] {
  return [...(openApi.components.schemas[schema]?.enum ?? [])].sort();
}
