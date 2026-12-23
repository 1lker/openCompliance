import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { isNotFoundError } from "../shared/apiError";
import { isNullableString, isNullableTimestamp, isOneOf, isPositiveSafeInteger, isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

export type EvidencePrecheck = components["schemas"]["EvidencePrecheck"];
export type PrecheckFinding = components["schemas"]["PrecheckFinding"];

const STATES = ["waiting", "done", "failed", "not_sent"] as const satisfies readonly EvidencePrecheck["state"][];
const OUTCOMES = ["seems_to_fit", "look_closer", "cannot_tell"] as const satisfies readonly PrecheckFinding["outcome"][];

function decodeFinding(value: unknown): PrecheckFinding {
  if (!isRecord(value) || typeof value.aspect !== "string" || typeof value.reason !== "string"
    || !isOneOf(OUTCOMES, value.outcome)
    || (value.source !== undefined && value.source !== null
      && (!isRecord(value.source) || typeof value.source.quote !== "string" || !isRecord(value.source.place)))) {
    throw new Error("Invalid pre-check finding");
  }
  return value as PrecheckFinding;
}

function decodePrecheck(value: unknown): EvidencePrecheck {
  if (!isRecord(value) || !isPositiveSafeInteger(value.version) || typeof value.controlId !== "string"
    || typeof value.controlTitle !== "string" || !isNullableString(value.itemName) || !isNullableString(value.evidenceRequestId)
    || !(value.attempt === null || isPositiveSafeInteger(value.attempt)) || !isOneOf(STATES, value.state)
    || !isNullableString(value.model) || !isNullableTimestamp(value.checkedAt) || !Array.isArray(value.findings)) {
    throw new Error("Invalid evidence pre-check");
  }
  return { ...value, findings: value.findings.map(decodeFinding) } as EvidencePrecheck;
}

export const precheckKey = (access: WorkspaceAccess, documentId: string) =>
  ["evidence-prechecks", ...sessionScopeKey(access), documentId] as const;

export const precheckAvailabilityKey = (access: WorkspaceAccess) =>
  ["evidence-precheck-availability", ...sessionScopeKey(access)] as const;

/** Whether the workspace's AI model reads new evidence, so that notes that could not be read may be missed. */
export async function readPrecheckAvailability(access: WorkspaceAccess, signal: AbortSignal): Promise<boolean> {
  const payload = await requestControlPayload("/api/evidence-prechecks/availability", access, { signal: withRequestTimeout(signal) });
  if (typeof payload.enabled !== "boolean") throw new Error("Invalid evidence pre-check availability");
  return payload.enabled;
}

/**
 * What the workspace's AI model noted about a document; empty while the pre-check is off and never read it, and for a
 * file this member may not open, which answers like one that does not exist.
 */
export async function readPrechecks(access: WorkspaceAccess, documentId: string, signal: AbortSignal): Promise<EvidencePrecheck[]> {
  const payload = await requestControlPayload(`/api/documents/${encodeURIComponent(documentId)}/prechecks`, access, {
    signal: withRequestTimeout(signal),
  }).catch((error: unknown) => {
    if (isNotFoundError(error)) return { prechecks: [] };
    throw error;
  });
  if (!Array.isArray(payload.prechecks)) throw new Error("Invalid evidence pre-checks");
  return payload.prechecks.map(decodePrecheck);
}
