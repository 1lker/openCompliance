import type { components, paths } from "./generated/schema";
import { clearAccessEnded, noteSessionRefusal } from "./access-ended/accessEnded";

type ChecksResponse =
  paths["/api/checks"]["get"]["responses"][200]["content"]["application/json"];
type OverviewResponse =
  paths["/api/overview"]["get"]["responses"][200]["content"]["application/json"];
type ExportRequest =
  paths["/api/checks/{id}/export"]["post"]["requestBody"]["content"]["application/json"];

export type Evidence = ChecksResponse;
export type Overview = OverviewResponse;
export type CheckSummary = components["schemas"]["CheckSummary"];
export type WorkspaceAccess = NonNullable<ChecksResponse["access"]>;
export type Check = ChecksResponse["checks"][number];
export type CheckStatus = Check["status"];
export type Observation = Check["observations"][number];
export type CheckSource = components["schemas"]["CheckSource"];

export class ApiError extends Error {
  constructor(readonly status: number) {
    super(`Evidence request failed (HTTP ${status})`);
    this.name = "ApiError";
  }
}

const validCheckStatuses = new Set<string>(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const validProviders = new Set<string>(["github", "google_workspace"]);
const validCoverage = new Set<string>(["complete", "partial", "unknown"]);
const validHealth = new Set<string>(["not_configured", "configured", "verified", "degraded", "revoked"]);
const validCoverageReasons = new Set<string>([
  "missing_permission",
  "pagination_gap",
  "rate_limit",
  "source_unavailable",
  "out_of_licence",
]);
const validRoles = new Set<string>(["operator", "reviewer", "tester", "participant"]);

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function decodeWorkspaceAccess(value: unknown): WorkspaceAccess {
  if (
    !isRecord(value)
    || typeof value.workspaceId !== "string"
    || value.workspaceId.length === 0
    || typeof value.memberId !== "string"
    || value.memberId.length === 0
    || typeof value.role !== "string"
    || !validRoles.has(value.role)
  ) {
    throw new Error("Invalid workspace session payload");
  }

  return {
    workspaceId: value.workspaceId,
    memberId: value.memberId,
    role: value.role as WorkspaceAccess["role"],
  };
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function decodeCheckSummary(value: unknown): CheckSummary {
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || typeof value.title !== "string"
    || typeof value.repository !== "string"
    || !isTimestamp(value.checkedAt)
    || typeof value.status !== "string"
    || !validCheckStatuses.has(value.status)
    || (value.provider !== undefined
      && value.provider !== null
      && (typeof value.provider !== "string" || !validProviders.has(value.provider)))
  ) {
    throw new Error("Invalid check summary payload");
  }

  return {
    id: value.id,
    title: value.title,
    repository: value.repository,
    checkedAt: value.checkedAt,
    status: value.status as CheckStatus,
    ...(typeof value.provider === "string" ? { provider: value.provider as CheckSource["provider"] } : {}),
  };
}

function decodeObservation(value: unknown): Observation {
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || typeof value.label !== "string"
    || typeof value.detail !== "string"
    || typeof value.recordedAt !== "string"
    || typeof value.source !== "string"
  ) {
    throw new Error("Invalid check observation payload");
  }

  return {
    id: value.id,
    label: value.label,
    detail: value.detail,
    recordedAt: value.recordedAt,
    source: value.source,
  };
}

function decodeCheckSource(value: unknown): CheckSource {
  if (
    !isRecord(value)
    || typeof value.provider !== "string"
    || !validProviders.has(value.provider)
    || typeof value.targetName !== "string"
    || typeof value.coverage !== "string"
    || !validCoverage.has(value.coverage)
    || !Array.isArray(value.coverageReasons)
    || !value.coverageReasons.every((reason) => typeof reason === "string" && validCoverageReasons.has(reason))
    || (value.health !== null && (typeof value.health !== "string" || !validHealth.has(value.health)))
  ) {
    throw new Error("Invalid check source payload");
  }

  return {
    provider: value.provider as CheckSource["provider"],
    targetName: value.targetName,
    coverage: value.coverage as CheckSource["coverage"],
    coverageReasons: value.coverageReasons as CheckSource["coverageReasons"],
    health: value.health as CheckSource["health"],
  };
}

function decodeCheck(value: unknown): Check {
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || typeof value.title !== "string"
    || typeof value.description !== "string"
    || typeof value.repository !== "string"
    || typeof value.checkedAt !== "string"
    || typeof value.status !== "string"
    || !validCheckStatuses.has(value.status)
    || typeof value.rule !== "string"
    || !Array.isArray(value.observations)
    || (value.bundleAvailable !== undefined
      && value.bundleAvailable !== null
      && typeof value.bundleAvailable !== "boolean")
  ) {
    throw new Error("Invalid check payload");
  }

  return {
    id: value.id,
    title: value.title,
    description: value.description,
    repository: value.repository,
    checkedAt: value.checkedAt,
    status: value.status as CheckStatus,
    rule: value.rule,
    observations: value.observations.map(decodeObservation),
    ...(value.bundleAvailable !== undefined ? { bundleAvailable: value.bundleAvailable } : {}),
    ...(value.source !== undefined && value.source !== null ? { source: decodeCheckSource(value.source) } : {}),
  };
}

function decodeOptionalAccess(value: unknown): WorkspaceAccess | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  const access = decodeWorkspaceAccess(value);
  if (access.role === "participant") throw new Error("Invalid evidence workspace scope");
  return access;
}

function decodeOverview(value: unknown): Overview {
  if (
    !isRecord(value)
    || !isNonNegativeSafeInteger(value.total)
    || !isNonNegativeSafeInteger(value.passed)
    || !isNonNegativeSafeInteger(value.failed)
    || !isNonNegativeSafeInteger(value.insufficientEvidence)
    || !isNonNegativeSafeInteger(value.repositoryCount)
    || (value.tenantCount !== undefined && !isNonNegativeSafeInteger(value.tenantCount))
    || (value.latestCheckedAt !== null && !isTimestamp(value.latestCheckedAt))
    || !Array.isArray(value.recentChecks)
    || value.recentChecks.length > 5
  ) {
    throw new Error("Invalid workspace overview payload");
  }

  const access = decodeOptionalAccess(value.access);

  return {
    total: value.total,
    passed: value.passed,
    failed: value.failed,
    insufficientEvidence: value.insufficientEvidence,
    repositoryCount: value.repositoryCount,
    tenantCount: value.tenantCount ?? 0,
    latestCheckedAt: value.latestCheckedAt,
    recentChecks: value.recentChecks.map(decodeCheckSummary),
    ...(access !== undefined ? { access } : {}),
  };
}

export function decodeEvidence(value: unknown): Evidence {
  if (!isRecord(value) || !Array.isArray(value.checks)) {
    throw new Error("Invalid checks response payload");
  }

  const access = decodeOptionalAccess(value.access);

  return {
    checks: value.checks.map(decodeCheck),
    ...(access !== undefined ? { access } : {}),
  };
}

export async function loadOverview(signal?: AbortSignal): Promise<Overview> {
  const response = await fetch("/api/overview", { signal, cache: "no-store" });
  if (!response.ok) {
    throw new ApiError(response.status);
  }

  return decodeOverview(await response.json());
}

export async function loadChecks(signal?: AbortSignal): Promise<Evidence> {
  const response = await fetch("/api/checks", { signal, cache: "no-store" });
  if (!response.ok) {
    throw new ApiError(response.status);
  }

  return decodeEvidence(await response.json());
}

export async function loadAuthentication(signal?: AbortSignal): Promise<boolean> {
  const response = await fetch("/api/authentication", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);

  const configuration: unknown = await response.json();
  if (!isRecord(configuration) || typeof configuration.oidc !== "boolean") {
    throw new Error("Invalid authentication configuration");
  }
  return configuration.oidc;
}

export async function changeSession(code?: string): Promise<void> {
  const response = await fetch("/api/session", code === undefined
    ? { method: "DELETE" }
    : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
  if (!response.ok) {
    if (code !== undefined) await noteSessionRefusal(response);
    throw new ApiError(response.status);
  }
  if (code !== undefined) clearAccessEnded();
}

async function requestCheckDownload(
  id: string,
  workspaceId: string,
  artifact: "export" | "bundle",
  signal?: AbortSignal,
): Promise<Blob> {
  const request: ExportRequest = { workspaceId };
  const response = await fetch(`/api/checks/${encodeURIComponent(id)}/${artifact}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
    signal,
  });
  if (!response.ok) throw new ApiError(response.status);
  return response.blob();
}

export function exportCheck(id: string, workspaceId: string, signal?: AbortSignal): Promise<Blob> {
  return requestCheckDownload(id, workspaceId, "export", signal);
}

export function downloadVerificationBundle(id: string, workspaceId: string, signal: AbortSignal): Promise<Blob> {
  return requestCheckDownload(id, workspaceId, "bundle", signal);
}

export async function loadSession(signal?: AbortSignal): Promise<WorkspaceAccess> {
  const response = await fetch("/api/session", { signal, cache: "no-store" });
  if (!response.ok) {
    await noteSessionRefusal(response);
    throw new ApiError(response.status);
  }
  return decodeWorkspaceAccess(await response.json());
}
