import { connectorText } from "../connectors/connectorText";
import type { ConnectorHealth } from "../connectors/transport";
import { apiErrorCode } from "../shared/apiError";
import {
  isIsoTimestamp,
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isOneOf,
  isRecord,
} from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";
import { connectorRequest } from "./request";

export const REPOSITORIES_PATH = "/api/connectors/github/repositories";

export type RepositoryScope = { workspaceId: string; memberId: string };

export type RepositoryDecision = "selected" | "out_of_scope";
export type RepositoryCoverage = "complete" | "incomplete" | "not_collected" | "not_covered";
export type RepositoryChange =
  | "undecided"
  | "no_scope_entry"
  | "scope_entry_retired"
  | "no_longer_accessible"
  | "renamed"
  | "transferred"
  | "archived";

export type RepositoryWindow = {
  from: string;
  until: string;
  recordedAt: string;
  complete: boolean;
  reason: string | null;
};

export type Repository = {
  repositoryId: string;
  fullName: string;
  previousNames: string[];
  accessible: boolean;
  archived: boolean;
  decision: RepositoryDecision | null;
  scopeEntry: { id: string; name: string } | null;
  reason: string | null;
  decidedBy: PersonRecord | null;
  decidedAt: string | null;
  decidedAtUpgrade: boolean;
  coverage: RepositoryCoverage | null;
  checkpoint: string | null;
  lastWindow: RepositoryWindow | null;
  health: ConnectorHealth | null;
};

export type NotCovered = {
  repositoryId: string;
  fullName: string;
  change: RepositoryChange;
  previousName: string | null;
};

/** N of M selected repositories complete, and how many repositories are not covered. */
export type RepositoryRollUp = { complete: number; selected: number; notCovered: number };

export type RepositoryReport = RepositoryScope & {
  rollUp: RepositoryRollUp;
  lastVerifiedAt: string | null;
  repositories: Repository[];
  notCovered: NotCovered[];
};

export type RepositoryDecisionInput =
  | { repositoryId: string; decision: "selected"; scopeEntryId: string }
  | { repositoryId: string; decision: "out_of_scope"; reason: string };

const decisions: readonly RepositoryDecision[] = ["selected", "out_of_scope"];
const coverages: readonly RepositoryCoverage[] = ["complete", "incomplete", "not_collected", "not_covered"];
const healths: readonly ConnectorHealth[] = ["unchecked", "healthy", "degraded", "failing", "disconnected"];
const changes: readonly RepositoryChange[] = [
  "undecided", "no_scope_entry", "scope_entry_retired", "no_longer_accessible", "renamed", "transferred", "archived",
];

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]*$/.test(value);
}

function orNull<T>(value: unknown, guard: (item: unknown) => item is T): T | null | undefined {
  return value === null ? null : guard(value) ? value : undefined;
}

function isPerson(value: unknown): value is PersonRecord {
  return isRecord(value) && isNonEmptyString(value.id) && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isWindow(value: unknown): value is RepositoryWindow {
  return isRecord(value) && isIsoTimestamp(value.from) && isIsoTimestamp(value.until) && isIsoTimestamp(value.recordedAt)
    && typeof value.complete === "boolean" && (value.reason === null || typeof value.reason === "string");
}

function isScopeEntry(value: unknown): value is { id: string; name: string } {
  return isRecord(value) && isId(value.id) && isNonEmptyString(value.name);
}

function decodeRepository(value: unknown): Repository {
  if (!isRecord(value)) throw new Error("Invalid GitHub repository");
  const decision = value.decision === null ? null : isOneOf(decisions, value.decision) ? value.decision : undefined;
  const coverage = value.coverage === null ? null : isOneOf(coverages, value.coverage) ? value.coverage : undefined;
  const health = value.health === null ? null : isOneOf(healths, value.health) ? value.health : undefined;
  const scopeEntry = orNull(value.scopeEntry, isScopeEntry);
  const reason = orNull(value.reason, (item): item is string => typeof item === "string");
  const decidedBy = orNull(value.decidedBy, isPerson);
  const decidedAt = orNull(value.decidedAt, isIsoTimestamp);
  const checkpoint = orNull(value.checkpoint, isIsoTimestamp);
  const lastWindow = orNull(value.lastWindow, isWindow);
  if (!isId(value.repositoryId) || !isNonEmptyString(value.fullName) || !Array.isArray(value.previousNames)
    || !value.previousNames.every(isNonEmptyString) || typeof value.accessible !== "boolean"
    || typeof value.archived !== "boolean" || typeof value.decidedAtUpgrade !== "boolean"
    || decision === undefined || coverage === undefined || health === undefined || scopeEntry === undefined
    || reason === undefined || decidedBy === undefined || decidedAt === undefined || checkpoint === undefined
    || lastWindow === undefined) {
    throw new Error("Invalid GitHub repository");
  }
  return {
    repositoryId: value.repositoryId,
    fullName: value.fullName,
    previousNames: value.previousNames,
    accessible: value.accessible,
    archived: value.archived,
    decision,
    scopeEntry,
    reason,
    decidedBy,
    decidedAt,
    decidedAtUpgrade: value.decidedAtUpgrade,
    coverage,
    checkpoint,
    lastWindow,
    health,
  };
}

function decodeNotCovered(value: unknown): NotCovered {
  if (!isRecord(value) || !isId(value.repositoryId) || !isNonEmptyString(value.fullName)
    || !isOneOf(changes, value.change)
    || (value.previousName !== null && !isNonEmptyString(value.previousName))) {
    throw new Error("Invalid not-covered repository");
  }
  return { repositoryId: value.repositoryId, fullName: value.fullName, change: value.change, previousName: value.previousName };
}

/** The roll-up the schedule summary carries; absent or null when the workspace has no connection. */
export function decodeRollUp(value: unknown): RepositoryRollUp | null {
  if (!isRecord(value) || !isNonNegativeSafeInteger(value.complete) || !isNonNegativeSafeInteger(value.selected)
    || !isNonNegativeSafeInteger(value.notCovered) || value.complete > value.selected) {
    return null;
  }
  return { complete: value.complete, selected: value.selected, notCovered: value.notCovered };
}

function decodeReport(payload: unknown, scope: RepositoryScope): RepositoryReport {
  if (!isRecord(payload) || payload.workspaceId !== scope.workspaceId || payload.memberId !== scope.memberId
    || !Array.isArray(payload.repositories) || !Array.isArray(payload.notCovered)) {
    throw new Error("Invalid GitHub repositories");
  }
  const rollUp = decodeRollUp(payload.rollUp);
  const lastVerifiedAt = orNull(payload.lastVerifiedAt, isIsoTimestamp);
  if (!rollUp || lastVerifiedAt === undefined) throw new Error("Invalid GitHub repositories");
  return {
    ...scope,
    rollUp,
    lastVerifiedAt,
    repositories: payload.repositories.map(decodeRepository),
    notCovered: payload.notCovered.map(decodeNotCovered),
  };
}

function post(body: object, signal: AbortSignal): RequestInit {
  return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal };
}

export async function readRepositories(scope: RepositoryScope, signal: AbortSignal): Promise<RepositoryReport> {
  return decodeReport(await connectorRequest(REPOSITORIES_PATH, { signal }), scope);
}

/** Lists the installation again; a repository it no longer reaches comes back not accessible. */
export async function verifyRepositories(scope: RepositoryScope, signal: AbortSignal): Promise<RepositoryReport> {
  const body = { workspaceId: scope.workspaceId, memberId: scope.memberId };
  return decodeReport(await connectorRequest(`${REPOSITORIES_PATH}/verify`, post(body, signal)), scope);
}

export async function decideRepository(
  scope: RepositoryScope,
  decision: RepositoryDecisionInput,
  signal: AbortSignal,
): Promise<RepositoryReport> {
  const body = { workspaceId: scope.workspaceId, memberId: scope.memberId, decisions: [decision] };
  return decodeReport(await connectorRequest(`${REPOSITORIES_PATH}/decisions`, post(body, signal)), scope);
}

const listingMessages = () => new Map([
  ["connector_disconnected", connectorText("providers.github.githubIsDisconnectedReconnectItOnConnectorsTo")],
  ["source_timeout", connectorText("providers.github.githubDidNotRespondInTimeTryAgain")],
  ["source_unavailable", connectorText("providers.github.githubCouldNotListTheRepositoriesTryAgain")],
  ["source_scope_unavailable", connectorText("providers.github.theGitHubAppCouldNotListRepositoriesWith")],
  ["source_authentication_failed", connectorText("providers.github.githubAppAuthenticationFailed")],
  ["source_rate_limited", connectorText("providers.github.githubRateLimitedTheRequestTryAgainLater")],
]);

export function listingFailureMessage(failure: unknown): string {
  const code = apiErrorCode(failure);
  if (code && listingMessages().has(code)) {
    return listingMessages().get(code) as string;
  }
  if (failure instanceof DOMException && failure.name === "TimeoutError") return connectorText("providers.github.listingTimedOutTryAgain");
  return connectorText("providers.github.couldNotListTheRepositoriesTryAgain");
}

/** Why a decision was refused: `scopeEntry` belongs under the scope entry field, the rest to the form. */
export type DecisionFailure = { field?: "scopeEntry"; message: string };

export function decisionFailure(failure: unknown): DecisionFailure {
  const code = apiErrorCode(failure);
  switch (code) {
    case "invalid_scope_entry":
      return { field: "scopeEntry", message: connectorText("providers.github.chooseAnEntryThatIsInScopeToday") };
    case "repository_not_accessible":
      return { message: connectorText("providers.github.githubNoLongerListsThisRepositorySoIt") };
    case "github_repository_on_another_server":
      return { message: connectorText("providers.github.repositoryNumberUsedOnAnotherGitHub") };
    case "not_found":
      return { message: connectorText("providers.github.thisRepositoryIsNoLongerListedVerifyRepositories") };
    case "invalid_request":
      return { message: connectorText("providers.github.theDecisionWasNotValidCheckWhatYou") };
    default:
      return { message: connectorText("providers.github.couldNotSaveThisDecisionTryAgain") };
  }
}
