import { ApiError } from "../api";
import type { components, paths } from "../generated/schema";

type VerifyConnection = paths["/api/connectors/github/verify"]["post"];
export type VerificationScope = VerifyConnection["requestBody"]["content"]["application/json"];
export type VerificationResult = VerifyConnection["responses"][200]["content"]["application/json"];
type CoverageWindow = components["schemas"]["CoverageWindow"];

/** Upper bound for one verification request: a little above the server's own limit on the GitHub calls. */
export const VERIFICATION_TIMEOUT_MS = 35_000;

const providerMessages = new Map([
  ["source_rate_limited", "GitHub rate limited the request. Try again later."],
  ["source_scope_unavailable", "The GitHub App could not verify access to the configured repository with the required read permissions."],
  ["source_authentication_failed", "GitHub App authentication failed."],
  ["source_coverage_incomplete", "GitHub returned incomplete source data."],
  ["source_page_limit", "GitHub comparison pagination reached its limit."],
  ["source_window_limit", "The window exceeded the pull request limit."],
  ["source_timeout", "GitHub did not respond in time."],
  ["source_unavailable", "GitHub could not supply the repository data."],
]);

class VerificationProviderError extends ApiError {
  constructor(readonly explanation: string | undefined, status = 502) {
    super(status);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isTimestamp(value: unknown): value is string {
  return typeof value === "string"
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)
    && Number.isFinite(Date.parse(value));
}

function isCoverageWindow(value: unknown): value is CoverageWindow {
  return isRecord(value) && isTimestamp(value.from) && isTimestamp(value.until)
    && isTimestamp(value.recordedAt)
    && ((value.complete === true && value.reason === null)
      || (value.complete === false && typeof value.reason === "string"));
}

export function collectionFailureMessage(reason: string | null): string | undefined {
  if (reason === null) return undefined;
  return providerMessages.get(reason) ?? "The collector did not record a recognized reason.";
}

export function verificationFailureMessage(failure: unknown): string {
  if (failure instanceof VerificationProviderError) {
    return failure.explanation ?? "GitHub could not verify the configured repository.";
  }
  if (failure instanceof ApiError && failure.status === 429) {
    return "GitHub rate limited the verification. Try again later.";
  }
  if (failure instanceof ApiError && failure.status === 404) {
    return "The configured connection is no longer available.";
  }
  if (failure instanceof DOMException && failure.name === "TimeoutError") {
    return "Verification timed out. Try again.";
  }
  return "Try again.";
}

export async function verifyConnection(
  { workspaceId, memberId }: VerificationScope,
  signal: AbortSignal,
): Promise<VerificationResult> {
  const response = await fetch("/api/connectors/github/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId, memberId } satisfies VerificationScope),
    cache: "no-store",
    signal,
  });
  if (response.status === 409) {
    const payload: unknown = await response.json().catch(() => undefined);
    if (isRecord(payload) && payload.error === "connector_disconnected") {
      throw new VerificationProviderError(
        "GitHub is disconnected. Reconnect it on Connectors to verify.",
        409,
      );
    }
    throw new ApiError(response.status);
  }
  if (response.status === 502) {
    const payload: unknown = await response.json().catch(() => undefined);
    const message = isRecord(payload) && typeof payload.error === "string"
      ? providerMessages.get(payload.error)
      : undefined;
    throw new VerificationProviderError(message);
  }
  if (!response.ok) throw new ApiError(response.status);
  const payload: unknown = await response.json();
  if (!isRecord(payload) || payload.workspaceId !== workspaceId || payload.memberId !== memberId
    || payload.reachability !== "reachable" || !isRecord(payload.coverage)) {
    throw new Error("Invalid GitHub connection verification");
  }
  const { checkpoint, lastWindow } = payload.coverage;
  if ((checkpoint !== null && !isTimestamp(checkpoint))
    || (lastWindow !== null && !isCoverageWindow(lastWindow))) {
    throw new Error("Invalid GitHub collection coverage");
  }
  return { workspaceId, memberId, reachability: payload.reachability, coverage: { checkpoint, lastWindow } };
}
