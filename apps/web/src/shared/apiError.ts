import { isRecord } from "./decoders";

/**
 * Shared HTTP API error carrying the response status and optional server-reported error code and payload.
 * `reason` mirrors `code` so callers inspecting either `.code` or `.reason` read the same value.
 */
export class ApiError extends Error {
  readonly reason?: string;

  constructor(
    readonly status: number,
    readonly code?: string,
    readonly payload?: unknown,
    /** The server's `x-request-id` for the failed request, which its log carries. */
    readonly requestId?: string,
  ) {
    super(`Evidence request failed (HTTP ${status})`);
    this.name = "ApiError";
    this.reason = code;
  }
}

/** Extracts a non-empty `error` code string from a decoded JSON error body, if present. */
export function errorCodeFromPayload(payload: unknown): string | undefined {
  if (!isRecord(payload) || typeof payload.error !== "string") return undefined;
  return payload.error.length > 0 ? payload.error : undefined;
}

/** Attempts to parse a response body as JSON, returning `undefined` on non-JSON or empty bodies. */
export async function readErrorPayload(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return undefined;
  }
}

/** Reads the server-reported `error` code from a non-OK HTTP response, if present. */
export async function readErrorCode(response: Response): Promise<string | undefined> {
  return errorCodeFromPayload(await readErrorPayload(response));
}

/** Builds an `ApiError` from a non-OK HTTP response, reading its JSON `error` code and optional payload. */
export async function readApiError(
  response: Response,
  options?: { includePayload?: boolean },
): Promise<ApiError> {
  const payload = await readErrorPayload(response);
  const code = errorCodeFromPayload(payload);
  return new ApiError(response.status, code, options?.includePayload ? payload : undefined);
}

/**
 * Refusals of one choice by who makes it, such as approving a text one wrote oneself. The member keeps the view, the
 * record and what they typed, so the form that sent the change says why it was refused.
 */
const OWN_CHOICE_REFUSALS = new Set([
  "answer_sender_is_preparer", "independent_approver_required", "lead_reviewer_required", "new_hire_own_checklist",
  "new_hire_self_confirmation", "not_named_approver", "offboarding_self_confirmation",
]);

/** Refusals of one record. The member's role still includes the view, but what they had read of the record may have to go. */
const RECORD_REFUSALS = new Set(["audit_record_withdrawn", "unredacted_export_restricted"]);

function isOwnChoiceRefusal(error: ApiError) {
  return error.status === 403 && OWN_CHOICE_REFUSALS.has(error.code ?? "");
}

/**
 * Whether `error` is an `ApiError` representing an unauthenticated (401) or forbidden (403) response. A refusal of one
 * choice by who makes it is not one: the member's access has not changed.
 */
export function isAuthError(error: unknown): error is ApiError {
  return error instanceof ApiError && (error.status === 401 || (error.status === 403 && !isOwnChoiceRefusal(error)));
}

/**
 * Whether `error` refuses one record or one choice (`OWN_CHOICE_REFUSALS`, `RECORD_REFUSALS`) and so renders inline
 * without revalidating or ending the session.
 */
export function isRecordLevelForbiddenError(error: unknown): error is ApiError {
  return error instanceof ApiError
    && error.status === 403
    && (isOwnChoiceRefusal(error) || RECORD_REFUSALS.has(error.code ?? ""));
}

/**
 * Whether `error` is the public example's refusal of a change (`403 example_read_only`). The member's role still
 * includes the view, so the save fails where it was made and the shell says why; it never reaches the session.
 */
export function isExampleReadOnlyError(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status === 403 && error.code === "example_read_only";
}

/** Whether `error` is an `ApiError` representing a not-found (404) response. */
export function isNotFoundError(error: unknown): error is ApiError {
  return error instanceof ApiError && error.status === 404;
}

/**
 * Whether `error` is the server's `503 server_busy`: it had no free database connection in time. Every other 503
 * names something that is missing or switched off, so a screen that explains those must leave this one out.
 */
export function isServerBusyError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 503 && error.code === "server_busy";
}

/** Returns the server-reported error code when `error` is an `ApiError`, otherwise `undefined`. */
export function apiErrorCode(error: unknown): string | undefined {
  return error instanceof ApiError ? error.code : undefined;
}
