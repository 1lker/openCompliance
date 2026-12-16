import { translate } from "../i18n/securityOperations";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, operations } from "../generated/schema";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload, isAuthError } from "../shared/apiError";
import { isNonBlankString, isPositiveSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

export type FrameworkTagKind = components["schemas"]["FrameworkTagKind"];
export type ProwlerSuggestionStatus = components["schemas"]["ProwlerSuggestionStatus"];
export type ProwlerSuggestionDecisionAction = components["schemas"]["ProwlerSuggestionDecisionAction"];
export type ProwlerFrameworkSuggestionCounts = components["schemas"]["ProwlerFrameworkSuggestionCounts"];
export type ProwlerFrameworkSuggestion = components["schemas"]["ProwlerFrameworkSuggestionView"];
export type ProwlerFrameworkSuggestionsPage = components["schemas"]["ProwlerFrameworkSuggestionsPage"];
export type DecideProwlerFrameworkSuggestionRequest = components["schemas"]["DecideProwlerFrameworkSuggestionRequest"];
export type DecideProwlerFrameworkSuggestionResponse = components["schemas"]["DecideProwlerFrameworkSuggestionResponse"];
export type ListProwlerFrameworkSuggestionsQuery =
  NonNullable<operations["listProwlerFrameworkSuggestions"]["parameters"]["query"]>;

export type SuggestionFilters = {
  framework?: FrameworkTagKind;
  status?: ProwlerSuggestionStatus;
};

export type ConfirmSuggestionInput = {
  decision: "confirm";
  requestId: string;
  controlId: string;
  expectedRevision: number;
  packFramework: string;
  packEdition: string;
  requirementIdentifier: string;
};

export type DismissSuggestionInput = {
  decision: "dismiss";
  requestId: string;
};

export type DecideSuggestionInput = ConfirmSuggestionInput | DismissSuggestionInput;

export class ProwlerSuggestionsScopeError extends Error {
  constructor(message = "Prowler framework suggestions response was outside the current workspace scope") {
    super(message);
    this.name = "ProwlerSuggestionsScopeError";
  }
}

const VALID_FRAMEWORKS: ReadonlySet<string> = new Set<FrameworkTagKind>(["soc2", "iso27001", "gdpr"]);
const VALID_STATUSES: ReadonlySet<string> = new Set<ProwlerSuggestionStatus>(["pending", "confirmed", "dismissed"]);
const POSITIVE_ID_PATTERN = /^[1-9][0-9]*$/;

export function frameworkDisplayName(framework: FrameworkTagKind): string {
  return translate(`prowler.suggestions.${framework}`);
}

export function suggestionFrameworkOptions() {
  return (["soc2", "iso27001", "gdpr"] as const).map((value) => ({
    value,
    label: frameworkDisplayName(value),
  }));
}

export function suggestionStatusOptions() {
  return (["pending", "confirmed", "dismissed"] as const).map((value) => ({
    value,
    label: translate(`prowler.suggestions.${value}`),
  }));
}

export function isSuggestionFramework(value: string | null | undefined): value is FrameworkTagKind {
  return typeof value === "string" && VALID_FRAMEWORKS.has(value);
}

export function isSuggestionStatus(value: string | null | undefined): value is ProwlerSuggestionStatus {
  return typeof value === "string" && VALID_STATUSES.has(value);
}

function isPositiveId(value: unknown): value is string {
  return typeof value === "string" && POSITIVE_ID_PATTERN.test(value);
}

function requireScope(
  payload: unknown,
  access: WorkspaceAccess,
): asserts payload is Record<string, unknown> {
  if (
    !isRecord(payload)
    || !isRecord(payload.access)
    || access.role !== "operator"
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)
  ) {
    throw new ProwlerSuggestionsScopeError();
  }
}

function decodeSuggestion(value: unknown, expectedScanId: string): ProwlerFrameworkSuggestion {
  if (
    !isRecord(value)
    || !isPositiveId(value.id)
    || !isPositiveId(value.scanId)
    || value.scanId !== expectedScanId
    || !Array.isArray(value.prowlerCheckIds)
    || !value.prowlerCheckIds.every(isNonBlankString)
    || !isSuggestionFramework(typeof value.framework === "string" ? value.framework : null)
    || !isNonBlankString(value.sourceFrameworkKey)
    || !isNonBlankString(value.sourceRequirementCode)
    || !isNonBlankString(value.suggestedPackFramework)
    || !isNonBlankString(value.suggestedPackEdition)
    || !isNonBlankString(value.suggestedRequirementIdentifier)
    || !isSuggestionStatus(typeof value.status === "string" ? value.status : null)
    || (value.confirmedControlId !== null && !isPositiveId(value.confirmedControlId))
    || (value.confirmedControlRevision !== null && !isPositiveSafeInteger(value.confirmedControlRevision))
    || (value.confirmedRequirementId !== null && !isPositiveId(value.confirmedRequirementId))
    || (value.decidedByMemberId !== null && !isValidMemberId(value.decidedByMemberId))
    || (value.decidedAt !== null && !isTimestamp(value.decidedAt))
  ) {
    throw new ProwlerSuggestionsScopeError("Invalid Prowler framework suggestion payload");
  }

  return {
    id: value.id,
    scanId: value.scanId,
    prowlerCheckIds: [...value.prowlerCheckIds],
    framework: value.framework as FrameworkTagKind,
    sourceFrameworkKey: value.sourceFrameworkKey,
    sourceRequirementCode: value.sourceRequirementCode,
    suggestedPackFramework: value.suggestedPackFramework,
    suggestedPackEdition: value.suggestedPackEdition,
    suggestedRequirementIdentifier: value.suggestedRequirementIdentifier,
    status: value.status as ProwlerSuggestionStatus,
    confirmedControlId: value.confirmedControlId,
    confirmedControlRevision: value.confirmedControlRevision,
    confirmedRequirementId: value.confirmedRequirementId,
    decidedByMemberId: value.decidedByMemberId,
    decidedAt: value.decidedAt,
  };
}

function decodeSuggestionsPage(
  payload: unknown,
  access: WorkspaceAccess,
  expectedScanId: string,
): ProwlerFrameworkSuggestionsPage {
  requireScope(payload, access);
  const { suggestions, nextAfter } = payload;
  if (
    !Array.isArray(suggestions)
    || (nextAfter !== null && !isPositiveId(nextAfter))
  ) {
    throw new ProwlerSuggestionsScopeError("Invalid Prowler framework suggestions page");
  }
  return {
    access,
    suggestions: suggestions.map((item) => decodeSuggestion(item, expectedScanId)),
    nextAfter,
  };
}

function decodeDecisionResponse(
  payload: unknown,
  access: WorkspaceAccess,
  expectedScanId: string,
  expectedSuggestionId: string,
): DecideProwlerFrameworkSuggestionResponse {
  requireScope(payload, access);
  const suggestion = decodeSuggestion(payload.suggestion, expectedScanId);
  if (suggestion.id !== expectedSuggestionId) {
    throw new ProwlerSuggestionsScopeError("Mismatched framework suggestion ID in decision response");
  }
  return { access, suggestion };
}

async function requestJson(path: string, options: RequestInit): Promise<{ payload: unknown; status: number }> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload));
  }
  return { payload, status: response.status };
}

function suggestionsBasePath(scanId: string): string {
  return `/api/prowler-imports/${encodeURIComponent(scanId)}/framework-suggestions`;
}

export async function listFrameworkSuggestions(
  access: WorkspaceAccess,
  scanId: string,
  filters: SuggestionFilters,
  after: string | null,
  signal: AbortSignal,
): Promise<ProwlerFrameworkSuggestionsPage> {
  if (access.role !== "operator") throw new ProwlerSuggestionsScopeError();
  const query = new URLSearchParams();
  if (filters.framework) query.set("framework", filters.framework);
  if (filters.status) query.set("status", filters.status);
  if (after) query.set("after", after);
  const base = suggestionsBasePath(scanId);
  const path = query.size > 0 ? `${base}?${query}` : base;
  const { payload } = await requestJson(path, { signal });
  return decodeSuggestionsPage(payload, access, scanId);
}

/**
 * Builds the exact decision request payload enforced by the API (`deny_unknown_fields`):
 * - `dismiss` omits every target/control field (sending any target field returns 400).
 * - `confirm` includes `controlId`, `expectedRevision`, and the shipped pack requirement target.
 */
export function buildSuggestionDecisionBody(
  access: WorkspaceAccess,
  input: DecideSuggestionInput,
): DecideProwlerFrameworkSuggestionRequest {
  if (input.decision === "dismiss") {
    return {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      requestId: input.requestId,
      decision: "dismiss",
    };
  }
  return {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId: input.requestId,
    decision: "confirm",
    controlId: input.controlId,
    expectedRevision: input.expectedRevision,
    packOrigin: "shipped",
    packFramework: input.packFramework,
    packEdition: input.packEdition,
    requirementIdentifier: input.requirementIdentifier,
  };
}

export async function decideFrameworkSuggestion(
  access: WorkspaceAccess,
  scanId: string,
  suggestionId: string,
  input: DecideSuggestionInput,
  signal: AbortSignal,
): Promise<DecideProwlerFrameworkSuggestionResponse> {
  if (access.role !== "operator") throw new ProwlerSuggestionsScopeError();
  const body = buildSuggestionDecisionBody(access, input);
  const path = `${suggestionsBasePath(scanId)}/${encodeURIComponent(suggestionId)}/decision`;
  const { payload } = await requestJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  return decodeDecisionResponse(payload, access, scanId, suggestionId);
}

export function isSuggestionsAuthFailure(error: unknown): error is ApiError {
  return isAuthError(error);
}

export function describeSuggestionDecisionError(
  error: unknown,
  action: ProwlerSuggestionDecisionAction,
): string {
  if (error instanceof ApiError) {
    if (error.status === 409) {
      switch (error.code) {
        case "suggestion_already_decided":
          return translate("prowler.decision.decided");
        case "framework_pack_not_active":
          return translate("prowler.decision.inactive");
        case "revision_changed":
          return translate("prowler.decision.revised");
        default:
          return translate("prowler.decision.conflict");
      }
    }
    if (error.status === 422) {
      return translate("prowler.decision.invalidMapping");
    }
    if (error.status === 404) {
      return action === "confirm"
        ? translate("prowler.decision.controlMissing")
        : translate("prowler.decision.missing");
    }
    if (error.status === 400) {
      return action === "confirm"
        ? translate("prowler.decision.invalidConfirm")
        : translate("prowler.decision.invalidDismiss");
    }
    if (error.status === 403) {
      return translate("prowler.decision.denied");
    }
    if (error.status === 401) {
      return translate("prowler.decision.expired");
    }
  }
  return action === "confirm"
    ? translate("prowler.decision.confirmFailed")
    : translate("prowler.decision.dismissFailed");
}
