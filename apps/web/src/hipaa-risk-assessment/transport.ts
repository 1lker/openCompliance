import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { components } from "../generated/schema";
import { createRisk, isRiskScore, type RiskScore } from "../risk-register/transport";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableTimestamp,
  isOneOf,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { isRoleRestricted } from "../workspace-session/selectors";
import { VIEW } from "./route";
import { csvSeparator } from "../shared/download";

export type SafeguardFamily = "administrative" | "physical" | "technical" | "organizational" | "documentation";
export type ThreatSource = "human-intentional" | "human-unintentional" | "environmental" | "technical";
export type SafeguardStatus = "implemented" | "partial" | "not_implemented" | "not_applicable";
export type VersionState = "open" | "completed";

export type PersonRef = { id: string; displayName: string; active?: boolean };

export type Safeguard = {
  id: string;
  family: SafeguardFamily;
  standard: string;
  specification: string | null;
  required: boolean;
  summary: string;
};

export type Threat = {
  key: string;
  title: string;
  description: string;
  source: ThreatSource;
  safeguards: string[];
  suggestedLikelihood: RiskScore;
  suggestedImpact: RiskScore;
  riskTemplate: { title: string; treatment: string };
};

export type Catalogue = { safeguards: Safeguard[]; threats: Threat[] };

export type VersionSummary = {
  version: number;
  state: VersionState;
  openedAt: string;
  openedBy: PersonRef;
  completedAt: string | null;
  completedBy: PersonRef | null;
  safeguardsAnswered: number;
  safeguardsTotal: number;
  threatsTotal: number;
  threatsRated: number;
  threatsApplicable: number;
  highRisks: number;
  linkedRisks: number;
};

export type AssessmentSummary = {
  id: string;
  title: string;
  createdAt: string;
  createdBy: PersonRef;
  currentVersion: VersionSummary;
};

export type SafeguardAnswer = {
  safeguardId: string;
  status: SafeguardStatus;
  note: string;
  answeredAt: string;
  answeredBy: PersonRef;
};

export type ThreatRating = {
  threatKey: string;
  applicable: boolean;
  likelihood: RiskScore | null;
  impact: RiskScore | null;
  note: string;
  riskId: string | null;
  ratedAt: string;
  ratedBy: PersonRef;
};

export type Assessment = {
  id: string;
  title: string;
  createdAt: string;
  createdBy: PersonRef;
  /** Newest first. */
  versions: VersionSummary[];
  version: VersionSummary;
  safeguards: SafeguardAnswer[];
  threats: ThreatRating[];
};

export type ThreatRatingInput = {
  applicable: boolean;
  likelihood: RiskScore | null;
  impact: RiskScore | null;
  note: string;
};

export const SAFEGUARD_FAMILIES = [
  "administrative",
  "physical",
  "technical",
  "organizational",
  "documentation",
] as const satisfies readonly SafeguardFamily[];

export const THREAT_SOURCES = [
  "human-unintentional",
  "human-intentional",
  "technical",
  "environmental",
] as const satisfies readonly ThreatSource[];

export const SAFEGUARD_STATUSES = [
  "implemented",
  "partial",
  "not_implemented",
  "not_applicable",
] as const satisfies readonly SafeguardStatus[];

const VERSION_STATES = ["open", "completed"] as const satisfies readonly VersionState[];

type Schemas = components["schemas"];

const basePath = "/api/hipaa-sra";
const assessmentsPath = `${basePath}/assessments`;

function assessmentPath(id: string) {
  return `${assessmentsPath}/${encodeURIComponent(id)}`;
}

/**
 * One call to the assessment routes. The server admits only the members who manage the program; an echoed session, when
 * a response carries one, must be the reader's own.
 */
async function request(path: string, access: WorkspaceAccess, init: RequestInit = {}) {
  if (isRoleRestricted(access, VIEW)) throw new ControlScopeError();
  const response = await fetch(path, { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload, response.headers.get("x-request-id") ?? undefined);
  }
  if (isRecord(payload) && payload.access !== undefined) {
    const echoed = payload.access;
    if (!isRecord(echoed) || !sameMemberScope(echoed as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
      throw new ControlScopeError();
    }
  }
  return { payload, status: response.status };
}

function write(path: string, access: WorkspaceAccess, method: "POST" | "PUT", body: object, signal: AbortSignal) {
  return request(path, access, {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
}

function isPersonRef(value: unknown): value is PersonRef {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isSafeguard(value: unknown): value is Safeguard {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && isOneOf(SAFEGUARD_FAMILIES, value.family)
    && typeof value.standard === "string"
    && (value.specification === null || typeof value.specification === "string")
    && typeof value.required === "boolean"
    && typeof value.summary === "string";
}

function isThreat(value: unknown): value is Threat {
  return isRecord(value)
    && isNonEmptyString(value.key)
    && typeof value.title === "string"
    && typeof value.description === "string"
    && isOneOf(THREAT_SOURCES, value.source)
    && Array.isArray(value.safeguards) && value.safeguards.every((id) => typeof id === "string")
    && isRiskScore(value.suggestedLikelihood)
    && isRiskScore(value.suggestedImpact)
    && isRecord(value.riskTemplate)
    && typeof value.riskTemplate.title === "string"
    && typeof value.riskTemplate.treatment === "string";
}

function isVersionSummary(value: unknown): value is VersionSummary {
  return isRecord(value)
    && isPositiveSafeInteger(value.version)
    && isOneOf(VERSION_STATES, value.state)
    && isTimestamp(value.openedAt)
    && isPersonRef(value.openedBy)
    && isNullableTimestamp(value.completedAt)
    && (value.completedBy === null || isPersonRef(value.completedBy))
    && isNonNegativeSafeInteger(value.safeguardsAnswered)
    && isNonNegativeSafeInteger(value.safeguardsTotal)
    && isNonNegativeSafeInteger(value.threatsTotal)
    && isNonNegativeSafeInteger(value.threatsRated)
    && isNonNegativeSafeInteger(value.threatsApplicable)
    && isNonNegativeSafeInteger(value.highRisks)
    && isNonNegativeSafeInteger(value.linkedRisks);
}

function isAssessmentSummary(value: unknown): value is AssessmentSummary {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && typeof value.title === "string"
    && isTimestamp(value.createdAt)
    && isPersonRef(value.createdBy)
    && isVersionSummary(value.currentVersion);
}

function isSafeguardAnswer(value: unknown): value is SafeguardAnswer {
  return isRecord(value)
    && isNonEmptyString(value.safeguardId)
    && isOneOf(SAFEGUARD_STATUSES, value.status)
    && typeof value.note === "string"
    && isTimestamp(value.answeredAt)
    && isPersonRef(value.answeredBy);
}

function isThreatRating(value: unknown): value is ThreatRating {
  if (!isRecord(value)) return false;
  const rated = value.applicable === true
    ? isRiskScore(value.likelihood) && isRiskScore(value.impact)
    : value.applicable === false
      && (value.likelihood === null || isRiskScore(value.likelihood))
      && (value.impact === null || isRiskScore(value.impact));
  return rated
    && isNonEmptyString(value.threatKey)
    && typeof value.note === "string"
    && (value.riskId === null || isNonEmptyString(value.riskId))
    && isTimestamp(value.ratedAt)
    && isPersonRef(value.ratedBy);
}

function isAssessment(value: unknown): value is Assessment {
  return isRecord(value)
    && isNonEmptyString(value.id)
    && typeof value.title === "string"
    && isTimestamp(value.createdAt)
    && isPersonRef(value.createdBy)
    && Array.isArray(value.versions) && value.versions.length > 0 && value.versions.every(isVersionSummary)
    && isVersionSummary(value.version)
    && Array.isArray(value.safeguards) && value.safeguards.every(isSafeguardAnswer)
    && Array.isArray(value.threats) && value.threats.every(isThreatRating);
}

function decodeAssessment(payload: unknown, expectedId?: string): Assessment {
  if (!isAssessment(payload) || (expectedId !== undefined && payload.id !== expectedId)) {
    throw new Error("Invalid HIPAA risk assessment");
  }
  return payload;
}

export async function readCatalogue(access: WorkspaceAccess, signal: AbortSignal): Promise<Catalogue> {
  const { payload } = await request(`${basePath}/catalogue`, access, { signal });
  if (
    !isRecord(payload)
    || !Array.isArray(payload.safeguards) || !payload.safeguards.every(isSafeguard)
    || !Array.isArray(payload.threats) || !payload.threats.every(isThreat)
  ) {
    throw new Error("Invalid HIPAA catalogue");
  }
  return { safeguards: payload.safeguards, threats: payload.threats };
}

export async function listAssessments(access: WorkspaceAccess, signal: AbortSignal): Promise<AssessmentSummary[]> {
  const { payload } = await request(assessmentsPath, access, { signal });
  if (!isRecord(payload) || !Array.isArray(payload.assessments) || !payload.assessments.every(isAssessmentSummary)) {
    throw new Error("Invalid HIPAA risk assessment list");
  }
  return payload.assessments;
}

/** The assessment at `version`, or at its newest version when `version` is null. */
export async function readAssessment(
  access: WorkspaceAccess,
  id: string,
  version: number | null,
  signal: AbortSignal,
): Promise<Assessment> {
  const path = version === null ? assessmentPath(id) : `${assessmentPath(id)}/versions/${version}`;
  const { payload } = await request(path, access, { signal });
  const assessment = decodeAssessment(payload, id);
  if (version !== null && assessment.version.version !== version) throw new Error("Invalid HIPAA risk assessment version");
  return assessment;
}

export async function createAssessment(
  access: WorkspaceAccess,
  title: string,
  requestId: string,
  signal: AbortSignal,
): Promise<Assessment> {
  const { payload } = await write(assessmentsPath, access, "POST", { title, requestId } satisfies Schemas["CreateHipaaSraAssessment"], signal);
  return decodeAssessment(payload);
}

export async function answerSafeguard(
  access: WorkspaceAccess,
  id: string,
  safeguardId: string,
  /** The answer this one replaces, or undefined for the first: the server refuses to replace a newer one. */
  read: SafeguardAnswer | undefined,
  input: { status: SafeguardStatus; note: string },
  signal: AbortSignal,
): Promise<SafeguardAnswer> {
  const { payload } = await write(`${assessmentPath(id)}/safeguards/${encodeURIComponent(safeguardId)}`, access, "PUT", { ...input, expectedUpdatedAt: read?.answeredAt ?? null } satisfies Schemas["AnswerHipaaSafeguard"], signal);
  if (!isSafeguardAnswer(payload) || payload.safeguardId !== safeguardId) throw new Error("Invalid safeguard answer");
  return payload;
}

export async function rateThreat(
  access: WorkspaceAccess,
  id: string,
  threatKey: string,
  /** The rating this one replaces, or undefined for the first: the server refuses to replace a newer one. */
  read: ThreatRating | undefined,
  input: ThreatRatingInput,
  signal: AbortSignal,
): Promise<ThreatRating> {
  const { payload } = await write(`${assessmentPath(id)}/threats/${encodeURIComponent(threatKey)}`, access, "PUT", { ...input, expectedUpdatedAt: read?.ratedAt ?? null } satisfies Schemas["RateHipaaThreat"], signal);
  if (!isThreatRating(payload) || payload.threatKey !== threatKey) throw new Error("Invalid threat rating");
  return payload;
}

export async function linkThreatRisk(
  access: WorkspaceAccess,
  id: string,
  threatKey: string,
  riskId: string,
  signal: AbortSignal,
): Promise<ThreatRating> {
  const { payload } = await write(`${assessmentPath(id)}/threats/${encodeURIComponent(threatKey)}/risk`, access, "PUT", { riskId } satisfies Schemas["LinkHipaaThreatRisk"], signal);
  if (!isThreatRating(payload) || payload.threatKey !== threatKey || payload.riskId !== riskId) {
    throw new Error("Invalid threat rating");
  }
  return payload;
}

export async function completeVersion(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<Assessment> {
  const { payload } = await write(`${assessmentPath(id)}/complete`, access, "POST", {} satisfies Schemas["CompleteHipaaSraVersion"], signal);
  return decodeAssessment(payload, id);
}

export async function startVersion(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  signal: AbortSignal,
): Promise<Assessment> {
  const { payload } = await write(`${assessmentPath(id)}/versions`, access, "POST", { requestId } satisfies Schemas["StartHipaaSraVersion"], signal);
  return decodeAssessment(payload, id);
}

/** Where the browser downloads one version as CSV. */
export function versionExportHref(id: string, version: number): string {
  return `${assessmentPath(id)}/versions/${version}/export?separator=${csvSeparator()}`;
}

/**
 * Records a rated threat in the risk register, owned by the reader, from the catalogue's proposal, and links it to the
 * threat. `requestId` stays the same across retries, so a retry after a failed link finds the risk it created.
 */
export async function addThreatToRiskRegister(
  access: WorkspaceAccess,
  id: string,
  threat: Threat,
  rating: ThreatRating,
  requestId: string,
  signal: AbortSignal,
): Promise<ThreatRating> {
  if (!rating.applicable || rating.likelihood === null || rating.impact === null) throw new ControlScopeError();
  const { risk } = await createRisk(access, {
    title: threat.riskTemplate.title,
    riskStatement: threat.description,
    scenarios: [],
    ownerMemberId: access.memberId,
    scopeEntryIds: [],
    likelihood: rating.likelihood,
    impact: rating.impact,
    residualLikelihood: null,
    residualImpact: null,
    treatment: { strategy: "mitigate", rationale: threat.riskTemplate.treatment },
    annexACodes: [],
    nextReviewOn: null,
  }, requestId, signal);
  return linkThreatRisk(access, id, threat.key, risk.id, signal);
}
