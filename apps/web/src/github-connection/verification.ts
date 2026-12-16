import { connectorText } from "../connectors/connectorText";
import type { components, paths } from "../generated/schema";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isIsoTimestamp, isRecord } from "../shared/decoders";

type VerifyConnection = paths["/api/connectors/github/verify"]["post"];
export type VerificationScope = VerifyConnection["requestBody"]["content"]["application/json"];
export type VerificationResult = VerifyConnection["responses"][200]["content"]["application/json"];
type CoverageWindow = components["schemas"]["CoverageWindow"];

const providerMessages = () => new Map([
  ["source_rate_limited", connectorText("providers.github.githubRateLimitedTheRequestTryAgainLater")],
  ["source_scope_unavailable", connectorText("providers.github.theGitHubAppCouldNotVerifyAccessTo")],
  ["source_authentication_failed", connectorText("providers.github.githubAppAuthenticationFailed")],
  ["source_coverage_incomplete", connectorText("providers.github.githubReturnedIncompleteSourceData")],
  ["source_page_limit", connectorText("providers.github.githubComparisonPaginationReachedItsLimit")],
  ["source_window_limit", connectorText("providers.github.theWindowExceededThePullRequestLimit")],
  ["source_timeout", connectorText("providers.github.githubDidNotRespondInTime")],
  ["source_unavailable", connectorText("providers.github.githubCouldNotSupplyTheRepositoryData")],
]);

class VerificationProviderError extends ApiError {
  constructor(readonly explanation: string | undefined, status = 502, code?: string) {
    super(status, code);
    this.name = "VerificationProviderError";
  }
}

function isCoverageWindow(value: unknown): value is CoverageWindow {
  return isRecord(value) && isIsoTimestamp(value.from) && isIsoTimestamp(value.until)
    && isIsoTimestamp(value.recordedAt)
    && ((value.complete === true && value.reason === null)
      || (value.complete === false && typeof value.reason === "string"));
}

export function collectionFailureMessage(reason: string | null): string | undefined {
  if (reason === null) return undefined;
  return providerMessages().get(reason) ?? connectorText("providers.github.theCollectorDidNotRecordARecognizedReason");
}

export function verificationFailureMessage(failure: unknown): string {
  if (failure instanceof VerificationProviderError) {
    return failure.explanation ?? connectorText("providers.github.githubCouldNotVerifyTheConfiguredRepository");
  }
  if (failure instanceof ApiError && failure.status === 429) {
    return connectorText("providers.github.githubRateLimitedTheVerificationTryAgainLater");
  }
  if (failure instanceof ApiError && failure.status === 404) {
    return connectorText("providers.github.theConfiguredConnectionIsNoLongerAvailable");
  }
  if (failure instanceof DOMException && failure.name === "TimeoutError") {
    return connectorText("providers.github.verificationTimedOutTryAgain");
  }
  return connectorText("providers.common.tryAgain");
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
    if (errorCodeFromPayload(payload) === "connector_disconnected") {
      throw new VerificationProviderError(
        connectorText("providers.github.githubIsDisconnectedReconnectItOnConnectorsTo3"),
        409,
        "connector_disconnected",
      );
    }
    throw new ApiError(response.status);
  }
  if (response.status === 502) {
    const payload: unknown = await response.json().catch(() => undefined);
    const code = errorCodeFromPayload(payload);
    const message = code ? providerMessages().get(code) : undefined;
    throw new VerificationProviderError(message, 502, code);
  }
  if (!response.ok) throw new ApiError(response.status);
  const payload: unknown = await response.json();
  if (!isRecord(payload) || payload.workspaceId !== workspaceId || payload.memberId !== memberId
    || payload.reachability !== "reachable" || !isRecord(payload.coverage)) {
    throw new Error("Invalid GitHub connection verification");
  }
  const { checkpoint, lastWindow } = payload.coverage;
  if ((checkpoint !== null && !isIsoTimestamp(checkpoint))
    || (lastWindow !== null && !isCoverageWindow(lastWindow))) {
    throw new Error("Invalid GitHub collection coverage");
  }
  return { workspaceId, memberId, reachability: payload.reachability, coverage: { checkpoint, lastWindow } };
}
