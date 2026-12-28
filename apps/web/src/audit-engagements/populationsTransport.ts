import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isOneOf,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { isMember, isValidSha256 } from "./helpers";
import { fetchJson } from "./http";

export type EngagementPopulations = components["schemas"]["EngagementPopulations"];
export type PopulationSummary = components["schemas"]["PopulationSummary"];
export type PopulationDetail = components["schemas"]["PopulationDetail"];
export type PopulationRow = components["schemas"]["PopulationRow"];
export type PopulationDraw = components["schemas"]["PopulationDraw"];
export type PopulationGap = components["schemas"]["PopulationGap"];
export type PopulationSource = components["schemas"]["PopulationSource"];
export type PopulationKind = components["schemas"]["PopulationKind"];
type AdministratorDirectory = components["schemas"]["AdministratorDirectory"];

const NEW_HIRE_GAPS = [
  "not_from_source", "before_source", "start_unknown", "left", "not_workforce", "found_late",
] as const satisfies readonly components["schemas"]["NewHireGap"][];

const KINDS: ReadonlySet<unknown> = new Set<PopulationKind>([
  "github_merged_pull_requests", "people_joined", "people_left", "policy_acknowledgements",
  "check_exceptions", "remediation_tasks", "administrator_accounts",
]);
const COMPLETENESS: ReadonlySet<unknown> = new Set(["complete", "incomplete", "unverified"]);
const GAP_STATES: ReadonlySet<unknown> = new Set(["incomplete", "not_collected", "not_connected", "evidence_unavailable"]);
const DIRECTORIES = ["google_workspace", "okta", "entra"] as const satisfies readonly AdministratorDirectory[];
const DRAW_METHODS: ReadonlySet<unknown> = new Set(["manual", "random"]);

function isPerson(value: unknown): boolean {
  return isRecord(value) && isNonEmptyString(value.id) && isPersonOf(value, value.id);
}

function isGap(value: unknown): value is PopulationGap {
  return isRecord(value) && isTimestamp(value.from) && isTimestamp(value.until) && GAP_STATES.has(value.state)
    && (value.reason === undefined || typeof value.reason === "string");
}

function isSummary(value: unknown): value is PopulationSummary {
  return isRecord(value) && isPositiveSafeInteger(Number(value.id)) && KINDS.has(value.kind)
    && isNonEmptyString(value.sourceLabel) && isNullableString(value.controlId) && isNullableString(value.controlTitle)
    && isPositiveSafeInteger(value.version) && typeof value.latest === "boolean"
    && isTimestamp(value.periodFrom) && isTimestamp(value.periodUntil) && isNonEmptyString(value.rule)
    && isNonNegativeSafeInteger(value.rowCount) && typeof value.digest === "string" && isValidSha256(value.digest)
    && COMPLETENESS.has(value.completeness) && Array.isArray(value.gaps) && value.gaps.every(isGap)
    && (value.completeness === "incomplete") === (value.gaps.length > 0)
    && isPerson(value.generatedBy) && isTimestamp(value.generatedAt) && isNullableTimestamp(value.releasedAt)
    && isNonNegativeSafeInteger(value.sampleCount) && isNonNegativeSafeInteger(value.outstandingSamples)
    && value.outstandingSamples <= value.sampleCount;
}

function isSource(value: unknown): value is PopulationSource {
  return isRecord(value) && KINDS.has(value.kind) && isNonEmptyString(value.label)
    && (value.repositoryId === undefined || isNonEmptyString(value.repositoryId))
    && (value.kind === "github_merged_pull_requests") === (value.repositoryId !== undefined)
    && (value.rosterId === undefined || isNonEmptyString(value.rosterId))
    && (value.kind === "policy_acknowledgements") === (value.rosterId !== undefined)
    && (value.directory === undefined || isOneOf(DIRECTORIES, value.directory))
    && (value.kind === "administrator_accounts") === (value.directory !== undefined)
    && (value.readAt === undefined || isTimestamp(value.readAt))
    && (value.needsRun === undefined || value.needsRun === true);
}

function isRow(value: unknown): value is PopulationRow {
  return isRecord(value) && isPositiveSafeInteger(value.ordinal) && isNonEmptyString(value.itemKey)
    && isNonEmptyString(value.label) && isTimestamp(value.occurredAt) && isRecord(value.facts)
    && isNullableString(value.drawId)
    && (value.evidence === undefined || value.evidence === "held" || value.evidence === "outstanding")
    && (value.drawId === null) === (value.evidence === undefined)
    && typeof value.offboardingRecord === "boolean" && typeof value.newHireRecord === "boolean"
    && (value.newHireGap === undefined || isOneOf(NEW_HIRE_GAPS, value.newHireGap))
    && isNullableString(value.requestId)
    && (value.requestNumber === null || isPositiveSafeInteger(value.requestNumber))
    && (value.requestId === null) === (value.requestNumber === null);
}

function isDraw(value: unknown): value is PopulationDraw {
  return isRecord(value) && isNonEmptyString(value.id) && DRAW_METHODS.has(value.method)
    && isNullableString(value.seed) && isNullableString(value.algorithm)
    && (value.method === "random") === (value.seed !== null)
    && typeof value.populationDigest === "string" && isValidSha256(value.populationDigest)
    && isPositiveSafeInteger(value.size) && isPerson(value.drawnBy) && isTimestamp(value.drawnAt)
    && Array.isArray(value.ordinals) && value.ordinals.length === value.size && value.ordinals.every(isPositiveSafeInteger);
}

function path(engagementId: string, ...parts: string[]) {
  return [`/api/audit-engagements/${encodeURIComponent(engagementId)}/populations`, ...parts.map(encodeURIComponent)].join("/");
}

function post(access: WorkspaceAccess, url: string, body: object, signal: AbortSignal) {
  return fetchJson(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
    signal,
  });
}

function summaryOf(payload: unknown): { access: WorkspaceAccess; population: PopulationSummary } {
  if (!isRecord(payload) || !isMember(payload.access) || !isSummary(payload.population)) {
    throw new Error("Invalid population");
  }
  return payload as { access: WorkspaceAccess; population: PopulationSummary };
}

/** The engagement's populations; for the operator, also what it can generate from. */
export async function listPopulations(engagementId: string, signal: AbortSignal): Promise<EngagementPopulations> {
  const payload = await fetchJson(path(engagementId), { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)
    || !Array.isArray(payload.populations) || !payload.populations.every(isSummary)
    || !Array.isArray(payload.sources) || !payload.sources.every(isSource)) {
    throw new Error("Invalid engagement populations");
  }
  return payload as EngagementPopulations;
}

/** One population with a page of rows (from `after`) and every draw. */
export async function readPopulation(
  engagementId: string,
  populationId: string,
  after: number | null,
  signal: AbortSignal,
): Promise<PopulationDetail> {
  const query = after === null ? "" : `?after=${after}`;
  const payload = await fetchJson(`${path(engagementId, populationId)}${query}`, { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access) || !isSummary(payload.population)
    || payload.population.id !== populationId
    || !Array.isArray(payload.rows) || !payload.rows.every(isRow)
    || !(payload.nextAfter === null || isPositiveSafeInteger(payload.nextAfter))
    || !Array.isArray(payload.draws) || !payload.draws.every(isDraw)) {
    throw new Error("Invalid population detail");
  }
  return payload as PopulationDetail;
}

export type GenerateInput =
  | { kind: "github_merged_pull_requests"; repositoryId: string; controlId?: string }
  | { kind: "policy_acknowledgements"; rosterId: string; controlId?: string }
  | { kind: "administrator_accounts"; directory: AdministratorDirectory; controlId?: string }
  | {
    kind: Exclude<PopulationKind, "github_merged_pull_requests" | "policy_acknowledgements" | "administrator_accounts">;
    controlId?: string;
  };

export async function generatePopulation(
  access: WorkspaceAccess,
  engagementId: string,
  input: GenerateInput,
  signal: AbortSignal,
) {
  return summaryOf(await post(access, path(engagementId), input, signal));
}

export async function releasePopulation(
  access: WorkspaceAccess,
  engagementId: string,
  populationId: string,
  signal: AbortSignal,
) {
  return summaryOf(await post(access, path(engagementId, populationId, "release"), {}, signal));
}

export type DrawInput =
  | { method: "random"; size: number; seed?: string }
  | { method: "manual"; ordinals: number[] };

export async function drawSamples(
  access: WorkspaceAccess,
  engagementId: string,
  populationId: string,
  input: DrawInput,
  signal: AbortSignal,
): Promise<{ population: PopulationSummary; draw: PopulationDraw }> {
  const payload = await post(access, path(engagementId, populationId, "draws"), input, signal);
  if (!isRecord(payload) || !isMember(payload.access) || !isSummary(payload.population) || !isDraw(payload.draw)) {
    throw new Error("Invalid draw");
  }
  return { population: payload.population, draw: payload.draw };
}

/** Where the browser downloads the population as CSV. */
export function populationExportHref(engagementId: string, populationId: string): string {
  return path(engagementId, populationId, "export");
}
