import { isNonNegativeSafeInteger, isRecord } from "../api";
import type { ConnectorHealth } from "../connectors/transport";
import { ControlApiError } from "../controls/transport";
import type { PersonRecord } from "../ui/Person";
import { connectorRequest } from "./request";
import { isTimestamp } from "./verification";

export const REPOSITORIES_PATH = "/api/connectors/github/repositories";

/** The longest out-of-scope reason the server stores. */
export const REASON_MAX_CHARS = 1000;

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

const decisions: readonly string[] = ["selected", "out_of_scope"] satisfies RepositoryDecision[];
const coverages: readonly string[] = ["complete", "incomplete", "not_collected", "not_covered"] satisfies RepositoryCoverage[];
const healths: readonly string[] = ["unchecked", "healthy", "degraded", "failing", "disconnected"] satisfies ConnectorHealth[];
const changes: readonly string[] = [
  "undecided", "no_scope_entry", "scope_entry_retired", "no_longer_accessible", "renamed", "transferred", "archived",
] satisfies RepositoryChange[];

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]*$/.test(value);
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function orNull<T>(value: unknown, guard: (item: unknown) => item is T): T | null | undefined {
  return value === null ? null : guard(value) ? value : undefined;
}

function isPerson(value: unknown): value is PersonRecord {
  return isRecord(value) && isText(value.id) && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isWindow(value: unknown): value is RepositoryWindow {
  return isRecord(value) && isTimestamp(value.from) && isTimestamp(value.until) && isTimestamp(value.recordedAt)
    && typeof value.complete === "boolean" && (value.reason === null || typeof value.reason === "string");
}

function isScopeEntry(value: unknown): value is { id: string; name: string } {
  return isRecord(value) && isId(value.id) && isText(value.name);
}

function oneOf<T extends string>(values: readonly string[], value: unknown): value is T {
  return typeof value === "string" && values.includes(value);
}

function decodeRepository(value: unknown): Repository {
  if (!isRecord(value)) throw new Error("Invalid GitHub repository");
  const decision = value.decision === null ? null : oneOf<RepositoryDecision>(decisions, value.decision) ? value.decision : undefined;
  const coverage = value.coverage === null ? null : oneOf<RepositoryCoverage>(coverages, value.coverage) ? value.coverage : undefined;
  const health = value.health === null ? null : oneOf<ConnectorHealth>(healths, value.health) ? value.health : undefined;
  const scopeEntry = orNull(value.scopeEntry, isScopeEntry);
  const reason = orNull(value.reason, (item): item is string => typeof item === "string");
  const decidedBy = orNull(value.decidedBy, isPerson);
  const decidedAt = orNull(value.decidedAt, isTimestamp);
  const checkpoint = orNull(value.checkpoint, isTimestamp);
  const lastWindow = orNull(value.lastWindow, isWindow);
  if (!isId(value.repositoryId) || !isText(value.fullName) || !Array.isArray(value.previousNames)
    || !value.previousNames.every(isText) || typeof value.accessible !== "boolean"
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
  if (!isRecord(value) || !isId(value.repositoryId) || !isText(value.fullName)
    || !oneOf<RepositoryChange>(changes, value.change)
    || (value.previousName !== null && !isText(value.previousName))) {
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
  const lastVerifiedAt = orNull(payload.lastVerifiedAt, isTimestamp);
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

const listingMessages = new Map([
  ["connector_disconnected", "GitHub is disconnected. Reconnect it on Connectors to list repositories."],
  ["source_timeout", "GitHub did not respond in time. Try again."],
  ["source_unavailable", "GitHub could not list the repositories. Try again later."],
  ["source_scope_unavailable", "The GitHub App could not list repositories with the permissions it was granted."],
  ["source_authentication_failed", "GitHub App authentication failed."],
  ["source_rate_limited", "GitHub rate limited the request. Try again later."],
]);

export function listingFailureMessage(failure: unknown): string {
  if (failure instanceof ControlApiError && failure.code && listingMessages.has(failure.code)) {
    return listingMessages.get(failure.code) as string;
  }
  if (failure instanceof DOMException && failure.name === "TimeoutError") return "Listing timed out. Try again.";
  return "Could not list the repositories. Try again.";
}

/** Why a decision was refused: `scopeEntry` belongs under the scope entry field, the rest to the form. */
export type DecisionFailure = { field?: "scopeEntry"; message: string };

export function decisionFailure(failure: unknown): DecisionFailure {
  const code = failure instanceof ControlApiError ? failure.code : undefined;
  switch (code) {
    case "invalid_scope_entry":
      return { field: "scopeEntry", message: "Choose an entry that is in scope today." };
    case "repository_not_accessible":
      return { message: "GitHub no longer lists this repository, so it cannot be selected. Verify repositories again, or mark it out of scope." };
    case "not_found":
      return { message: "This repository is no longer listed. Verify repositories to refresh the list." };
    case "invalid_request":
      return { message: "The decision was not valid. Check what you entered and try again." };
    default:
      return { message: "Could not save this decision. Try again." };
  }
}
