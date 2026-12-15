import { isProgramRecordId, isScopeDay } from "../program-scope/transport";
import { errorCodeFromPayload, readErrorPayload } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import type { EngagementScopeEntry } from "./assurance";
import { isRecordPeriod } from "./helpers";
import { EngagementApiError, type MissingRedaction } from "./types";

type InScopeDates = NonNullable<EngagementScopeEntry["inScope"]>[number];

function isInScopeDates(value: unknown): value is InScopeDates {
  return isRecord(value) && isScopeDay(value.inScopeFrom) && (value.retiredOn === null || isScopeDay(value.retiredOn));
}

/** A refused scope entry: its ID, name and every stretch of days it is in scope. */
function isRefusedScopeEntry(value: unknown): value is EngagementScopeEntry {
  return isRecord(value) && isProgramRecordId(value.id) && typeof value.kind === "string"
    && typeof value.name === "string" && value.name.length > 0
    && (value.inScope === undefined || (Array.isArray(value.inScope) && value.inScope.every(isInScopeDates)));
}

function isMissingRedaction(value: unknown): value is MissingRedaction {
  return isRecord(value) && typeof value.targetKind === "string" && typeof value.recordId === "string";
}

export async function parseErrorResponse(response: Response): Promise<EngagementApiError> {
  const body = await readErrorPayload(response);
  const code = errorCodeFromPayload(body);
  const refused = isRecord(body) && Array.isArray(body.refused)
    ? body.refused.filter(isRecordPeriod)
    : [];
  const refusedScopeEntries = isRecord(body) && Array.isArray(body.scopeEntries)
    ? body.scopeEntries.filter(isRefusedScopeEntry)
    : [];
  const missingRedactions = isRecord(body) && Array.isArray(body.missing)
    ? body.missing.filter(isMissingRedaction)
    : [];
  return new EngagementApiError(response.status, code, refused, refusedScopeEntries, missingRedactions);
}

export async function fetchJson(path: string, init: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...init, cache: "no-store" });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  return response.json();
}
