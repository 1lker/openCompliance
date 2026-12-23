import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import type { components } from "../generated/schema";
import { isNonBlankString, isRecord, isTimestamp } from "../shared/decoders";
import { requestControlPayload } from "./transport";

export type ControlTest = components["schemas"]["ControlTest"];

function isControlTest(value: unknown): value is ControlTest {
  return isRecord(value) && isNonBlankString(value.ruleId) && isNonBlankString(value.provider)
    && typeof value.title === "string" && isTimestamp(value.checkedAt)
    && (value.result === "passed" || value.result === "failed" || value.result === "insufficient_evidence");
}

/** The control's own tests with today's result: what its health counts beside the checks linked to it. */
export async function listControlTests(access: WorkspaceAccess, controlId: string, signal: AbortSignal): Promise<ControlTest[]> {
  const { tests } = await requestControlPayload(`/api/controls/${encodeURIComponent(controlId)}/tests`, access, { signal });
  if (!Array.isArray(tests) || !tests.every(isControlTest)) throw new Error("Invalid control tests");
  return tests;
}

/** The connector a test reads, by its name; a source without one of its own (a custom test) keeps the server's. */
export function testSourceName(provider: string): string {
  return Object.hasOwn(providerDisplay, provider)
    ? providerDisplay[provider as keyof typeof providerDisplay].label
    : provider;
}
