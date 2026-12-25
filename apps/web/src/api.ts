import type { components, paths } from "./generated/schema";
import { clearAccessEnded, noteSessionRefusal } from "./access-ended/accessEnded";
import { i18n } from "./i18n";
import { providerDisplay } from "./connectors/providerDisplay";
import { isPersonOf } from "./people/personRecord";
import { ApiError } from "./shared/apiError";
import { isNonNegativeSafeInteger, isPositiveSafeInteger, isRecord, isTimestamp } from "./shared/decoders";
import { createSignInThrottledError } from "./workspace-session/signInError";

export { ApiError, isNonNegativeSafeInteger, isRecord };

type CheckPageResponse =
  paths["/api/check-summaries"]["get"]["responses"][200]["content"]["application/json"];
type CheckDetailResponse =
  paths["/api/checks/{id}"]["get"]["responses"][200]["content"]["application/json"];
type OverviewResponse =
  paths["/api/overview"]["get"]["responses"][200]["content"]["application/json"];
type ExportRequest =
  paths["/api/checks/{id}/export"]["post"]["requestBody"]["content"]["application/json"];

export type Overview = OverviewResponse;
export type AuditMilestoneKind = components["schemas"]["AuditMilestoneKind"];
export type NextAuditMilestone = components["schemas"]["NextAuditMilestone"];
export type CollectionPauseNotice = components["schemas"]["CollectionPauseNotice"];
export type CheckSummary = components["schemas"]["CheckSummary"];
export type CheckDetail = Omit<CheckDetailResponse, "check" | "outOfScope" | "howToFix"> & { check: Check };
export type CheckCursor = components["schemas"]["CheckCursor"];
export type CheckPage = CheckPageResponse;
export type WorkspaceAccess = NonNullable<CheckPageResponse["access"]> & { embeddedOrigin?: string };
/** A check with the decision that keeps its repository out of scope and its test's instructions for a failure, which the response carries beside it. */
export type Check = CheckDetailResponse["check"] & Pick<CheckDetailResponse, "outOfScope" | "howToFix">;
export type CheckStatus = Check["status"];
export type Observation = Check["observations"][number];
export type CheckSource = components["schemas"]["CheckSource"];
export type SelfReportedSource = components["schemas"]["SelfReportedSource"];
export type ConnectorHealth = components["schemas"]["ConnectorHealth"];

const validCheckStatuses = new Set<string>(["passed", "failed", "insufficient_evidence", "not_applicable"]);
/** Every status the API reports for a check, as a decoder accepts it. */
export function isCheckStatus(value: unknown): value is CheckStatus {
  return typeof value === "string" && validCheckStatuses.has(value);
}

/** Every connector provider the API can send, derived from the exhaustive `providerDisplay` map. */
export function isConnectorProvider(value: unknown): value is CheckSource["provider"] {
  return typeof value === "string" && Object.hasOwn(providerDisplay, value);
}
const validCoverage = new Set<string>(["complete", "partial", "unknown"]);
const validHealth = new Set<ConnectorHealth>(["not_configured", "configured", "verified", "degraded", "revoked"]);
const validCoverageReasons: Record<CheckSource["coverageReasons"][number], true> = {
  missing_permission: true,
  pagination_gap: true,
  rate_limit: true,
  source_unavailable: true,
  credential_refused: true,
  out_of_licence: true,
  unconfirmed_roster: true,
  setting_not_set: true,
  overlapping_settings: true,
  no_people_roster: true,
  not_stated: true,
  not_in_use: true,
  too_early: true,
  contradictory: true,
  everything_left_out: true,
};
const validRoles = new Set<string>(["operator", "reviewer", "tester", "participant"]);
type Grant = components["schemas"]["Grant"];
const validPresets = new Set<string>([
  "administrator", "compliance_manager", "control_owner", "contributor", "approver",
] satisfies components["schemas"]["Preset"][]);
const validCapabilities = new Set<string>([
  "workspace_administration", "program_management", "contribution", "approval", "test_settings", "privacy", "legal_hold",
] satisfies Grant["capability"][]);
const validReaches = new Set<string>(["assigned_work", "own_controls", "workspace"] satisfies Grant["reach"][]);

function isGrant(value: unknown): value is Grant {
  return isRecord(value)
    && typeof value.capability === "string" && validCapabilities.has(value.capability)
    && typeof value.reach === "string" && validReaches.has(value.reach);
}

export function isConnectorHealth(value: unknown): value is ConnectorHealth {
  return typeof value === "string" && validHealth.has(value as ConnectorHealth);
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
  const { presets, capabilities, displayName, workspaceName, customRoleName, embeddedOrigin } = value;
  if (embeddedOrigin !== undefined && (typeof embeddedOrigin !== "string"
    || !embeddedOrigin.startsWith("https://") || embeddedOrigin.includes("*")
    || new URL(embeddedOrigin).origin !== embeddedOrigin)) {
    throw new Error("Invalid embedded session origin");
  }
  if (
    (presets !== undefined
      && (!Array.isArray(presets) || !presets.every((preset) => typeof preset === "string" && validPresets.has(preset))))
    || (capabilities !== undefined && (!Array.isArray(capabilities) || !capabilities.every(isGrant)))
    || (customRoleName !== undefined && typeof customRoleName !== "string")
    || (displayName !== undefined && typeof displayName !== "string")
    || (workspaceName !== undefined && typeof workspaceName !== "string")
  ) {
    throw new Error("Invalid workspace session payload");
  }

  return {
    workspaceId: value.workspaceId,
    memberId: value.memberId,
    role: value.role as WorkspaceAccess["role"],
    // An internal member's presets and what they grant, so views hide what they may not do.
    ...(presets !== undefined && { presets: presets as WorkspaceAccess["presets"] }),
    ...(capabilities !== undefined && { capabilities: capabilities as Grant[] }),
    // The names the account row shows: the member's own, and the workspace's once an administrator has set it.
    ...(customRoleName !== undefined && { customRoleName }),
    ...(displayName !== undefined && { displayName }),
    ...(workspaceName !== undefined && { workspaceName }),
    ...(embeddedOrigin !== undefined && { embeddedOrigin }),
  };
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
      && !isConnectorProvider(value.provider))
    || (value.retentionDueAt !== undefined
      && value.retentionDueAt !== null
      && !isTimestamp(value.retentionDueAt))
  ) {
    throw new Error("Invalid check summary payload");
  }

  return {
    id: value.id,
    title: value.title,
    repository: value.repository,
    checkedAt: value.checkedAt,
    status: value.status as CheckStatus,
    ...(value.explanation != null ? { explanation: decodeRowExplanation(value.explanation) } : {}),
    ...(value.finding != null ? { finding: decodeFinding(value.finding) } : {}),
    ...(isConnectorProvider(value.provider) ? { provider: value.provider } : {}),
    ...(value.retentionDueAt !== undefined ? { retentionDueAt: value.retentionDueAt } : {}),
    ...(value.selfReported !== undefined && value.selfReported !== null
      ? { selfReported: decodeSelfReported(value.selfReported) }
      : {}),
  };
}

/** The identifiers an observation names its source record by; none for an older observation. */
export function decodeObservationIdentifiers(value: unknown): Observation["identifiers"] {
  if (value === undefined || value === null) return undefined;
  if (!Array.isArray(value)) throw new Error("Invalid check observation payload");
  return value.map((item: unknown) => {
    if (!isRecord(item) || typeof item.label !== "string" || typeof item.value !== "string") {
      throw new Error("Invalid check observation payload");
    }
    return { label: item.label, value: item.value };
  });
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
    ...(value.identifiers !== undefined && value.identifiers !== null
      ? { identifiers: decodeObservationIdentifiers(value.identifiers) }
      : {}),
  };
}

/** Whether `value` lists only coverage reasons the API names. */
export function isCoverageReasons(value: unknown): value is CheckSource["coverageReasons"] {
  return Array.isArray(value)
    && value.every((reason) => typeof reason === "string" && Object.hasOwn(validCoverageReasons, reason));
}

export function decodeCheckSource(value: unknown): CheckSource {
  if (
    !isRecord(value)
    || !isConnectorProvider(value.provider)
    || (value.ruleId !== undefined && value.ruleId !== null && typeof value.ruleId !== "string")
    || typeof value.targetName !== "string"
    || typeof value.coverage !== "string"
    || !validCoverage.has(value.coverage)
    || !isCoverageReasons(value.coverageReasons)
    || (value.unsetSettings !== undefined
      && (!Array.isArray(value.unsetSettings) || !value.unsetSettings.every((item) => typeof item === "string")))
    || (value.overlappingSettings !== undefined
      && (!Array.isArray(value.overlappingSettings) || !value.overlappingSettings.every((item) => typeof item === "string")))
    || (value.enteredSettings !== undefined
      && (!Array.isArray(value.enteredSettings) || !value.enteredSettings.every((item) => typeof item === "string")))
    || (value.health !== null && !isConnectorHealth(value.health))
  ) {
    throw new Error("Invalid check source payload");
  }

  return {
    provider: value.provider,
    ...(typeof value.ruleId === "string" ? { ruleId: value.ruleId } : {}),
    targetName: value.targetName,
    coverage: value.coverage as CheckSource["coverage"],
    coverageReasons: value.coverageReasons as CheckSource["coverageReasons"],
    ...(Array.isArray(value.unsetSettings) && value.unsetSettings.length > 0
      ? { unsetSettings: value.unsetSettings as string[] }
      : {}),
    ...(Array.isArray(value.overlappingSettings) && value.overlappingSettings.length > 0
      ? { overlappingSettings: value.overlappingSettings as string[] }
      : {}),
    ...(Array.isArray(value.enteredSettings) && value.enteredSettings.length > 0
      ? { enteredSettings: value.enteredSettings as string[] }
      : {}),
    health: value.health as CheckSource["health"],
  };
}

/** Since when the check's repository is out of scope, and by whom, or its subscription, project, email domain or account is no longer read. */
function isOutOfScope(value: unknown): value is NonNullable<Check["outOfScope"]> {
  return isRecord(value)
    && isTimestamp(value.since)
    && (value.decidedBy === null || (isRecord(value.decidedBy) && typeof value.decidedBy.id === "string" && isPersonOf(value.decidedBy, value.decidedBy.id)));
}

const selfReportedCoverage: ReadonlySet<string> = new Set<SelfReportedSource["coverage"]>(["complete", "incomplete", "not_stated"]);

/** The custom rule and API token behind a self-reported check, which a script pushed. */
export function decodeSelfReported(value: unknown): SelfReportedSource {
  if (
    !isRecord(value)
    || typeof value.ruleId !== "string"
    || typeof value.ruleTitle !== "string"
    || typeof value.tokenName !== "string"
    || typeof value.coverage !== "string"
    || !selfReportedCoverage.has(value.coverage)
    || (value.coverageReason !== null && typeof value.coverageReason !== "string")
  ) {
    throw new Error("Invalid self-reported source payload");
  }
  return {
    ruleId: value.ruleId,
    ruleTitle: value.ruleTitle,
    tokenName: value.tokenName,
    coverage: value.coverage as SelfReportedSource["coverage"],
    coverageReason: value.coverageReason,
  };
}

/** Whether a payload's self-reported source is absent, as on a connector check, or well formed. */
export function isOptionalSelfReported(value: unknown): boolean {
  if (value === undefined || value === null) return true;
  try {
    decodeSelfReported(value);
    return true;
  } catch {
    return false;
  }
}

function decodeRowExplanation(value: unknown): NonNullable<CheckSummary["explanation"]> {
  if (!isRecord(value) || typeof value.description !== "string" || typeof value.rule !== "string"
    || !Array.isArray(value.observations)) throw new Error("Invalid check explanation");
  const observations = value.observations.map((item: unknown) => {
    if (!isRecord(item) || typeof item.label !== "string" || typeof item.detail !== "string") {
      throw new Error("Invalid check observation");
    }
    return { label: item.label, detail: item.detail };
  });
  return { description: value.description, rule: value.rule, observations };
}

type CheckFinding = NonNullable<CheckSummary["finding"]>;

export function decodeFinding(value: unknown): CheckFinding {
  if (!isRecord(value)
    || !isPositiveSafeInteger(value.failing)
    || (value.total == null ? value.unit !== "resource" : !isPositiveSafeInteger(value.total) || value.total < value.failing)
    || !Array.isArray(value.itemLabels) || value.itemLabels.length > value.failing
    || !value.itemLabels.every((label) => typeof label === "string")
    || (value.unit !== "resource" && value.unit !== "region" && value.unit !== "bucket" && value.unit !== "consoleUser"
      && value.unit !== "administrator" && value.unit !== "policy")) {
    throw new Error("Invalid check finding");
  }
  return { unit: value.unit, failing: value.failing, ...(isPositiveSafeInteger(value.total) ? { total: value.total } : {}), itemLabels: value.itemLabels };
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
    ...(value.finding != null ? { finding: decodeFinding(value.finding) } : {}),
    observations: value.observations.map(decodeObservation),
    ...(value.bundleAvailable !== undefined ? { bundleAvailable: value.bundleAvailable } : {}),
    ...(value.source !== undefined && value.source !== null ? { source: decodeCheckSource(value.source) } : {}),
    ...(value.selfReported !== undefined && value.selfReported !== null
      ? { selfReported: decodeSelfReported(value.selfReported) }
      : {}),
  };
}

function decodeOptionalAccess(value: unknown): WorkspaceAccess | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  const access = decodeWorkspaceAccess(value);
  if (access.role === "participant") throw new Error("Invalid evidence workspace scope");
  return access;
}

const CALENDAR_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const validAuditMilestoneKinds = new Set<string>([
  "as_of", "period_starts", "period_ends", "access_starts", "access_ends", "phase_ends",
] satisfies AuditMilestoneKind[]);

function isCalendarDate(value: unknown): value is string {
  if (typeof value !== "string" || !CALENDAR_DATE_PATTERN.test(value)) return false;
  const [year, month, day] = value.split("-").map(Number);
  const parsed = new Date(Date.UTC(year!, month! - 1, day!));
  return parsed.getUTCFullYear() === year
    && parsed.getUTCMonth() === month! - 1
    && parsed.getUTCDate() === day;
}

function decodeNextAuditMilestone(value: unknown): NextAuditMilestone {
  if (
    !isRecord(value)
    || typeof value.engagementId !== "string"
    || value.engagementId.length === 0
    || typeof value.engagementTitle !== "string"
    || value.engagementTitle.trim().length === 0
    || typeof value.kind !== "string"
    || !validAuditMilestoneKinds.has(value.kind)
    || !isCalendarDate(value.date)
  ) {
    throw new Error("Invalid workspace overview payload");
  }
  return {
    engagementId: value.engagementId,
    engagementTitle: value.engagementTitle,
    kind: value.kind as AuditMilestoneKind,
    date: value.date,
    ...(typeof value.phase === "string" ? { phase: value.phase } : {}),
  };
}

const validInstallationModes = new Set<string>(["production", "drill", "unconfirmed"]);

function decodeCollectionPauseNotice(value: unknown): CollectionPauseNotice {
  if (
    !isRecord(value)
    || typeof value.mode !== "string"
    || !validInstallationModes.has(value.mode)
    || (value.restoredFromBackupAt !== undefined
      && value.restoredFromBackupAt !== null
      && !isTimestamp(value.restoredFromBackupAt))
  ) {
    throw new Error("Invalid workspace overview payload");
  }
  return {
    mode: value.mode as CollectionPauseNotice["mode"],
    ...(value.restoredFromBackupAt !== undefined ? { restoredFromBackupAt: value.restoredFromBackupAt } : {}),
  };
}

function decodeOverview(value: unknown): Overview {
  if (
    !isRecord(value)
    || !isNonNegativeSafeInteger(value.total)
    || !isNonNegativeSafeInteger(value.passed)
    || !isNonNegativeSafeInteger(value.failed)
    || !isNonNegativeSafeInteger(value.insufficientEvidence)
    || (value.latestCheckedAt !== null && !isTimestamp(value.latestCheckedAt))
    || !Array.isArray(value.recentChecks)
    || value.recentChecks.length > 5
  ) {
    throw new Error("Invalid workspace overview payload");
  }

  const access = decodeOptionalAccess(value.access);
  const nextAuditMilestone = value.nextAuditMilestone !== undefined && value.nextAuditMilestone !== null
    ? decodeNextAuditMilestone(value.nextAuditMilestone)
    : undefined;
  const collectionPause = value.collectionPause !== undefined && value.collectionPause !== null
    ? decodeCollectionPauseNotice(value.collectionPause)
    : undefined;

  return {
    total: value.total,
    passed: value.passed,
    failed: value.failed,
    insufficientEvidence: value.insufficientEvidence,
    latestCheckedAt: value.latestCheckedAt,
    recentChecks: value.recentChecks.map(decodeCheckSummary),
    ...(nextAuditMilestone !== undefined ? { nextAuditMilestone } : {}),
    ...(collectionPause !== undefined ? { collectionPause } : {}),
    ...(access !== undefined ? { access } : {}),
  };
}

function decodeCheckCursor(value: unknown): CheckCursor {
  if (!isRecord(value) || !isTimestamp(value.checkedAt) || typeof value.id !== "string" || value.id.length === 0) {
    throw new Error("Invalid check page cursor");
  }
  if (value.status !== undefined && !isCheckStatus(value.status)) throw new Error("Invalid check cursor result");
  return { checkedAt: value.checkedAt, id: value.id, status: value.status };
}

export function decodeCheckPage(value: unknown): CheckPage {
  if (!isRecord(value) || !Array.isArray(value.checks) || value.nextCursor === undefined) {
    throw new Error("Invalid check page payload");
  }

  const access = decodeOptionalAccess(value.access);
  const resultCounts: Record<string, number> = {};
  if (value.resultCounts !== undefined) {
    if (!isRecord(value.resultCounts)) throw new Error("Invalid check result counts");
    for (const [status, count] of Object.entries(value.resultCounts)) {
      if (!isCheckStatus(status) || !isNonNegativeSafeInteger(count)) throw new Error("Invalid check result count");
      resultCounts[status] = count;
    }
  }

  return {
    ...(value.resultCounts !== undefined ? { resultCounts } : {}),
    checks: value.checks.map(decodeCheckSummary),
    nextCursor: value.nextCursor === null ? null : decodeCheckCursor(value.nextCursor),
    ...(access !== undefined ? { access } : {}),
  };
}

function decodeCheckDetail(value: unknown): CheckDetail {
  if (
    !isRecord(value)
    || (value.retentionDueAt !== undefined
      && value.retentionDueAt !== null
      && !isTimestamp(value.retentionDueAt))
    || (value.outOfScope !== undefined && value.outOfScope !== null && !isOutOfScope(value.outOfScope))
    || (value.howToFix !== undefined && typeof value.howToFix !== "string")
    || (value.blockers !== undefined && value.blockers !== null && !Array.isArray(value.blockers))
  ) {
    throw new Error("Invalid check detail payload");
  }

  const access = decodeOptionalAccess(value.access);

  return {
    check: {
      ...decodeCheck(value.check),
      ...(isOutOfScope(value.outOfScope) ? { outOfScope: value.outOfScope } : {}),
      ...(typeof value.howToFix === "string" ? { howToFix: value.howToFix } : {}),
    },
    ...(access !== undefined ? { access } : {}),
    ...(value.retentionDueAt !== undefined ? { retentionDueAt: value.retentionDueAt } : {}),
    ...(Array.isArray(value.blockers) ? { blockers: value.blockers as NonNullable<CheckDetail["blockers"]> } : {}),
  };
}

export async function loadOverview(signal?: AbortSignal): Promise<Overview> {
  // No screen shows the repository and tenant counts, and they read every recorded check.
  const response = await fetch("/api/overview?sourceCounts=false", { signal, cache: "no-store" });
  if (!response.ok) {
    throw new ApiError(response.status);
  }

  return decodeOverview(await response.json());
}

export type CheckPageRequest = {
  findingIds?: readonly string[];
  groupByResult?: boolean;
  cursor?: CheckCursor | null;
  search?: string;
  results?: readonly CheckSummary["status"][];
  providers?: readonly CheckSource["provider"][];
  repository?: string;
  /** Only current checks: the latest run of each rule on each target and every self-reported check. */
  current?: boolean;
};

/** One page of check summaries, newest first within each optional group, from the cursor of the page before it. */
export async function loadCheckPage(request: CheckPageRequest, signal?: AbortSignal): Promise<CheckPage> {
  const params = new URLSearchParams();
  if (request.findingIds?.length) params.set("findingIds", request.findingIds.join(","));
  if (request.search) {
    params.set("search", request.search);
    params.set("language", i18n.language);
  }
  if (request.results?.length) params.set("result", request.results.join(","));
  if (request.providers?.length) params.set("provider", request.providers.join(","));
  if (request.repository) params.set("repository", request.repository);
  if (request.groupByResult) params.set("groupByResult", "true");
  if (request.current) params.set("current", "true");
  if (request.cursor) {
    params.set("afterCheckedAt", request.cursor.checkedAt);
    params.set("afterId", request.cursor.id);
    if (request.cursor.status) params.set("afterResult", request.cursor.status);
  }
  const query = params.size > 0 ? `?${params}` : "";
  const response = await fetch(`/api/check-summaries${query}`, { signal, cache: "no-store" });
  if (!response.ok) {
    throw new ApiError(response.status);
  }

  return decodeCheckPage(await response.json());
}

/** One check with its observations; an unavailable check is an ApiError with status 404. */
export async function loadCheckDetail(
  id: string,
  signal?: AbortSignal,
): Promise<CheckDetail> {
  const response = await fetch(`/api/checks/${encodeURIComponent(id)}`, { signal, cache: "no-store" });
  if (!response.ok) {
    throw new ApiError(response.status);
  }

  return decodeCheckDetail(await response.json());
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

/** How this deployment signs people in, and its one workspace's ID when identity sign-in can name it. */
export type SignInOptions = { oidc: boolean; saml: boolean; workspaceId: string | null };

export async function loadSignInOptions(signal?: AbortSignal): Promise<SignInOptions> {
  const response = await fetch("/api/authentication", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);

  const configuration: unknown = await response.json();
  if (!isRecord(configuration) || typeof configuration.oidc !== "boolean") {
    throw new Error("Invalid authentication configuration");
  }
  const workspaceId = typeof configuration.workspaceId === "string" && configuration.workspaceId.trim()
    ? configuration.workspaceId
    : null;
  return { oidc: configuration.oidc, saml: configuration.saml === true, workspaceId };
}

export async function startSaml(input: components["schemas"]["SamlStart"], signal: AbortSignal) {
  const response = await fetch("/api/saml/start", {
    method: "POST", headers: { "Content-Type": "application/json" }, signal, body: JSON.stringify(input),
  });
  if (response.status === 429) throw createSignInThrottledError(response.headers.get("Retry-After"), response.headers.get("Date"));
  if (!response.ok) throw new ApiError(response.status);
  const data: unknown = await response.json();
  if (!isRecord(data) || typeof data.location !== "string" || new URL(data.location).protocol !== "https:") {
    throw new Error("Invalid sign-in address");
  }
  window.location.assign(data.location);
}

export async function changeSession(code?: string): Promise<void> {
  const response = await fetch("/api/session", code === undefined
    ? { method: "DELETE" }
    : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
  if (!response.ok) {
    if (code !== undefined) {
      if (response.status === 429) {
        throw createSignInThrottledError(response.headers.get("Retry-After"), response.headers.get("Date"));
      }
      await noteSessionRefusal(response);
    }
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

/** A check's portable connector record and the SHA-256 the server names for it, which the offline verifier takes. */
export type ConnectorRecordDownload = { blob: Blob; digest: string | null };

/**
 * Downloads the connector record of a check a connector recorded. `digest` is the `X-Content-SHA256` the response
 * names (`sha256:<hex>`), or null when the header is missing or malformed.
 */
export async function downloadConnectorRecord(
  id: string,
  workspaceId: string,
  signal: AbortSignal,
): Promise<ConnectorRecordDownload> {
  const request: ExportRequest = { workspaceId };
  const response = await fetch(`/api/checks/${encodeURIComponent(id)}/connector-record`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
    signal,
  });
  if (!response.ok) throw new ApiError(response.status);
  const named = response.headers.get("x-content-sha256")?.trim() ?? "";
  return { blob: await response.blob(), digest: /^sha256:[a-f0-9]{64}$/.test(named) ? named : null };
}

export async function loadSession(signal?: AbortSignal): Promise<WorkspaceAccess> {
  const response = await fetch("/api/session", { signal, cache: "no-store" });
  if (!response.ok) {
    await noteSessionRefusal(response);
    throw new ApiError(response.status);
  }
  return decodeWorkspaceAccess(await response.json());
}
