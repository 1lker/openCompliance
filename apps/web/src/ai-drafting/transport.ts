import type { WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonBlankString, isRecord } from "../shared/decoders";
import { DRAFTING_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

type Schema = components["schemas"];
export type DraftInput = Schema["PolicyDraftRequest"] | Schema["AnswerSuggestionRequest"];
type Source = Schema["DraftingSource"];
type AnswerOrigin = Schema["AnswerOrigin"];

export const availabilityKey = (access: WorkspaceAccess) => ["drafting-availability", ...sessionScopeKey(access)] as const;

export async function readAvailability(signal: AbortSignal) {
  const response = await fetch("/api/ai-drafting/availability", {
    cache: "no-store", signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await readApiError(response);
  const value: unknown = await response.json();
  return isRecord(value) && value.enabled === true;
}

/** The earlier questionnaire a library answer was imported from; null for one written in the app. */
export function isAnswerOrigin(value: unknown): value is AnswerOrigin | null {
  return value === null || (isRecord(value) && (value.importId === null || isNonBlankString(value.importId))
    && isNonBlankString(value.givenTo) && isControlDate(value.answeredOn)
    && isNonBlankString(value.givenInFile) && typeof value.isEdited === "boolean");
}

export function isDraftingSource(value: unknown): value is Source {
  return isRecord(value) && typeof value.kind === "string" && typeof value.id === "string"
    && typeof value.title === "string" && (value.revision == null || Number.isSafeInteger(value.revision))
    && isAnswerOrigin(value.origin ?? null);
}

export async function requestDraft(access: WorkspaceAccess, input: DraftInput, signal: AbortSignal) {
  const path = "templateId" in input ? "/api/ai-drafting/policy" : "/api/ai-drafting/answer";
  const { text, sources } = await requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal: withRequestTimeout(signal, DRAFTING_TIMEOUT_MS),
  });
  if (typeof text !== "string" || !text.trim() || !Array.isArray(sources) || !sources.length || !sources.every(isDraftingSource)) {
    throw new Error("Invalid drafting response");
  }
  return { text, sources };
}
