import { connectorText } from "../connectors/connectorText";
import { isConnectorHealth, type WorkspaceAccess } from "../api";
import { isPersonOf } from "../people/personRecord";
import { ApiError } from "../shared/apiError";
import { isNonEmptyString, isRecord, isTimestamp, isValidId } from "../shared/decoders";
import { GOOGLE_EXPORT_MAX_BYTES } from "../shared/limits";
import type {
  GoogleAdministrator,
  GoogleAdministratorRoles,
  GoogleAdminCoverageReason,
  GoogleConsentRequest,
  GoogleConsentStartContract,
  GoogleDirectoryEvaluation,
  GoogleDirectoryExportContract,
  GoogleDirectoryObservation,
  GoogleDirectoryOutcome,
  GoogleDirectorySourceError,
  GoogleLatestRunContract,
  GoogleReadRefusal,
  GoogleRecordedRunContract,
  GoogleRosterDecision,
  GoogleRosterDecisionEntry,
  GoogleRosterDifferenceKind,
  GoogleRosterDifferenceView,
  GoogleRosterEntry,
  GoogleWorkspaceStatus,
  NarrowedGoogleAdminReceipt,
  NarrowedGoogleLatestRun,
  NarrowedGoogleReceipt,
  NarrowedGoogleRecordedRun,
  NarrowedGoogleSelectedListRun,
  VerifiedGoogleDirectoryExport,
} from "./types";

export const GOOGLE_DIRECTORY_RULE_VERSION = "google-workspace.selected-super-admin-2sv@1";
export const GOOGLE_ADMIN_RULE_VERSION = "google-workspace.selected-super-admin-2sv@2";
export const GOOGLE_DIRECTORY_READ_SCOPE = "https://www.googleapis.com/auth/admin.directory.user.readonly";
export const GOOGLE_ROLE_READ_SCOPE = "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly";
export const GOOGLE_GROUP_MEMBER_READ_SCOPE = "https://www.googleapis.com/auth/admin.directory.group.member.readonly";
export const GOOGLE_POLICY_READ_SCOPE = "https://www.googleapis.com/auth/cloud-identity.policies.readonly";
export const GOOGLE_ORGUNIT_READ_SCOPE = "https://www.googleapis.com/auth/admin.directory.orgunit.readonly";
export const GOOGLE_CHROME_POLICY_READ_SCOPE = "https://www.googleapis.com/auth/chrome.management.policy.readonly";
export const GOOGLE_CHROMEOS_DEVICES_READ_SCOPE = "https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly";
export const GOOGLE_MOBILE_DEVICES_READ_SCOPE = "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly";
export const GOOGLE_CHROME_REPORTS_READ_SCOPE = "https://www.googleapis.com/auth/chrome.management.reports.readonly";
/** Optional: asked for only when an administrator turns vendor suggestions on, and no test reads it. */
export const GOOGLE_AUDIT_REPORTS_READ_SCOPE = "https://www.googleapis.com/auth/admin.reports.audit.readonly";
/** The read-only scopes consent asks for, in the order the server sends them. */
export const GOOGLE_SCOPES = [
  GOOGLE_DIRECTORY_READ_SCOPE,
  GOOGLE_ROLE_READ_SCOPE,
  GOOGLE_GROUP_MEMBER_READ_SCOPE,
  GOOGLE_POLICY_READ_SCOPE,
  GOOGLE_ORGUNIT_READ_SCOPE,
  GOOGLE_CHROME_POLICY_READ_SCOPE,
  GOOGLE_CHROMEOS_DEVICES_READ_SCOPE,
  GOOGLE_MOBILE_DEVICES_READ_SCOPE,
  GOOGLE_CHROME_REPORTS_READ_SCOPE,
] as const;
/** What each read-only scope lets collection read, in words. */
export const GOOGLE_SCOPE_NAMES: Readonly<Record<string, string>> = {
  get [GOOGLE_DIRECTORY_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readUsers"); },
  get [GOOGLE_ROLE_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readAdministratorRoles"); },
  get [GOOGLE_GROUP_MEMBER_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readGroupMembers"); },
  get [GOOGLE_POLICY_READ_SCOPE]() { return connectorText("providers.googleWorkspace.read2StepVerificationPolicies"); },
  get [GOOGLE_ORGUNIT_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readOrganizationalUnits"); },
  get [GOOGLE_CHROME_POLICY_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readChromeBrowserPolicies"); },
  get [GOOGLE_CHROMEOS_DEVICES_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readChromeOSDevices"); },
  get [GOOGLE_MOBILE_DEVICES_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readMobileDevices"); },
  get [GOOGLE_CHROME_REPORTS_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readChromeBrowserAndExtensionReports"); },
  get [GOOGLE_AUDIT_REPORTS_READ_SCOPE]() { return connectorText("providers.googleWorkspace.readAuditReports"); },
};
export const GOOGLE_DIRECTORY_EXPORT_FORMAT = "open-compliance.google-directory-run.v1";
export const GOOGLE_DIRECTORY_EXPORT_FILENAME = "google-directory-run.json" as const;

const LATEST_PATH = "/api/connectors/google-workspace/latest";
const START_PATH = "/api/connectors/google-workspace/start";
const STATUS_PATH = "/api/connectors/google-workspace/status";
const SCHEDULE_PATH = "/api/connectors/google-workspace/schedule";
const RUN_PATH = "/api/connectors/google-workspace/run";
const DISCONNECT_PATH = "/api/connectors/google-workspace/disconnect";
const ROSTER_PATH = "/api/connectors/google-workspace/roster";
const MAX_SELECTED_ACCOUNTS = 25;
const MAX_ID_LENGTH = 128;
const MAX_SIGNED_I64 = 9_223_372_036_854_775_807n;
const SHA256_HEADER_PATTERN = /^sha256:[0-9a-f]{64}$/;
const DIRECTORY_ID_PATTERN = /^[A-Za-z0-9_-]+$/;
const POSITIVE_RUN_ID_PATTERN = /^[1-9][0-9]*$/;

const VALID_OUTCOMES = new Set<string>(["passed", "failed", "insufficient_evidence"]);
const VALID_SOURCE_ERRORS = new Set<string>([
  "configuration",
  "authentication",
  "scope_denied",
  "rate_limited",
  "unavailable",
  "invalid_response",
  "response_too_large",
]);

const VALID_COVERAGE = new Set<string>(["complete", "partial", "unknown"]);
const VALID_COVERAGE_REASONS = new Set<string>([
  "missing_permission",
  "pagination_gap",
  "rate_limit",
  "source_unavailable",
  "credential_refused",
  "out_of_licence",
  "unconfirmed_roster",
  "setting_not_set",
  "overlapping_settings",
  "no_people_roster",
  "not_stated",
  "not_in_use",
  "too_early",
  "contradictory",
  "everything_left_out",
]);
const VALID_DIFFERENCE_KINDS = new Set<string>(["new", "removed", "unexpected"]);
const VALID_HEALTH = new Set<string>(["not_configured", "configured", "verified", "degraded", "revoked"]);
const SCOPE_SET = new Set<string>([...GOOGLE_SCOPES, GOOGLE_AUDIT_REPORTS_READ_SCOPE]);

export const SOURCE_ERROR_DESCRIPTIONS: Record<GoogleDirectorySourceError, string> = {
  get configuration() { return connectorText("providers.googleWorkspace.theCollectionSettingsOnTheServerDoNot"); },
  get authentication() { return connectorText("providers.googleWorkspace.googleDidNotAcceptTheOperatorSSign"); },
  get scope_denied() { return connectorText("providers.googleWorkspace.googleDidNotAllowReadingOneOfThe"); },
  get rate_limited() { return connectorText("providers.googleWorkspace.googleAskedOpenComplianceToSlowDownSo"); },
  get unavailable() { return connectorText("providers.googleWorkspace.googleDirectoryCouldNotBeReached"); },
  get invalid_response() { return connectorText("providers.googleWorkspace.googleReturnedAccountDataThatDoesNotMatch"); },
  get response_too_large() { return connectorText("providers.common.theResponseWasLargerThanTheDeploymentAllows"); },
};

export class GooglePayloadError extends Error {
  constructor(message = "Invalid Google Workspace payload") {
    super(message);
    this.name = "GooglePayloadError";
  }
}

export class GoogleExportIntegrityError extends Error {
  constructor(message = "Google Directory export failed integrity verification") {
    super(message);
    this.name = "GoogleExportIntegrityError";
  }
}

/**
 * The keys a contract object carries. Listing every key of the generated type is checked at compile
 * time, so a field added to the API cannot be left out of a decoder unnoticed.
 */
function contractKeys<Contract>() {
  return <const Keys extends readonly (keyof Contract)[]>(
    keys: Exclude<keyof Contract, Keys[number]> extends never ? Keys : never,
  ): Keys => keys;
}

function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const present = Object.keys(value);
  return present.length === keys.length && keys.every((key) => key in value);
}

const GOOGLE_LATEST_RUN_KEYS = contractKeys<GoogleLatestRunContract>()(["latest", "health", "refusals"]);
const GOOGLE_RECORDED_RUN_KEYS = contractKeys<GoogleRecordedRunContract>()(["id", "recordedAt", "receipt", "checkId"]);

export function isValidRunId(value: unknown): value is string {
  if (typeof value !== "string" || !POSITIVE_RUN_ID_PATTERN.test(value)) return false;
  try {
    const parsed = BigInt(value);
    return parsed >= 1n && parsed <= MAX_SIGNED_I64;
  } catch {
    return false;
  }
}

function isValidDirectoryId(value: unknown): value is string {
  return (
    typeof value === "string"
    && value.length >= 1
    && value.length <= MAX_ID_LENGTH
    && DIRECTORY_ID_PATTERN.test(value)
  );
}

function isValidOperatorAccess(access: WorkspaceAccess): boolean {
  return (
    access.role === "operator"
    && access.workspaceId !== "demo"
    && isValidId(access.workspaceId)
  );
}

function decodeAccountName(value: unknown): GoogleDirectoryObservation["name"] {
  if (
    !isRecord(value)
    || Object.keys(value).some((key) => key !== "fullName")
    || (value.fullName !== undefined && typeof value.fullName !== "string")
  ) {
    throw new GooglePayloadError("Invalid Google Directory account name");
  }
  return value.fullName === undefined ? {} : { fullName: value.fullName };
}

function decodeObservation(
  value: unknown,
  expectedCustomerId: string,
): GoogleDirectoryObservation {
  if (!isRecord(value)) {
    throw new GooglePayloadError("Invalid Google Directory account observation");
  }
  const { id, customerId, isAdmin, suspended, archived, isEnrolledIn2Sv, isEnforcedIn2Sv, primaryEmail, name } = value;
  const optional = Number(primaryEmail !== undefined) + Number(name !== undefined);
  if (
    Object.keys(value).length !== 7 + optional
    || !isValidDirectoryId(id)
    || !isValidDirectoryId(customerId)
    || customerId !== expectedCustomerId
    || typeof isAdmin !== "boolean"
    || typeof suspended !== "boolean"
    || typeof archived !== "boolean"
    || typeof isEnrolledIn2Sv !== "boolean"
    || typeof isEnforcedIn2Sv !== "boolean"
    || (primaryEmail !== undefined && typeof primaryEmail !== "string")
  ) {
    throw new GooglePayloadError("Invalid Google Directory account observation fields");
  }
  return {
    id,
    customerId,
    isAdmin,
    suspended,
    archived,
    isEnrolledIn2Sv,
    isEnforcedIn2Sv,
    ...(primaryEmail === undefined ? {} : { primaryEmail }),
    ...(name === undefined ? {} : { name: decodeAccountName(name) }),
  };
}

function decodeEvaluation(value: unknown): GoogleDirectoryEvaluation {
  if (!isRecord(value) || Object.keys(value).length !== 2) {
    throw new GooglePayloadError("Invalid Google Directory evaluation");
  }
  const { ruleVersion, outcome } = value;
  if (
    ruleVersion !== GOOGLE_DIRECTORY_RULE_VERSION
    || typeof outcome !== "string"
    || !VALID_OUTCOMES.has(outcome)
  ) {
    throw new GooglePayloadError("Invalid Google Directory rule evaluation");
  }
  return {
    ruleVersion,
    outcome: outcome as GoogleDirectoryOutcome,
  };
}

export function decodeGoogleReceipt(value: unknown): NarrowedGoogleReceipt {
  if (!isRecord(value) || Object.keys(value).length !== 6) {
    throw new GooglePayloadError("Invalid Google Directory receipt");
  }
  const { customerId, selectedUserIds, coverage, sourceError, check, observations } = value;
  if (
    !isValidDirectoryId(customerId)
    || customerId === "my_customer"
    || !Array.isArray(selectedUserIds)
    || selectedUserIds.length < 1
    || selectedUserIds.length > MAX_SELECTED_ACCOUNTS
    || !selectedUserIds.every(isValidDirectoryId)
    || new Set(selectedUserIds).size !== selectedUserIds.length
    || (coverage !== "complete" && coverage !== "incomplete")
    || (sourceError !== null && (typeof sourceError !== "string" || !VALID_SOURCE_ERRORS.has(sourceError)))
    || !Array.isArray(observations)
  ) {
    throw new GooglePayloadError("Invalid Google Directory receipt scope or coverage");
  }

  const decodedCheck = decodeEvaluation(check);
  const narrowedUserIds: readonly string[] = [...selectedUserIds];

  if (coverage === "incomplete") {
    if (sourceError === null || observations.length !== 0) {
      throw new GooglePayloadError("Incomplete Google Directory coverage must name a source error and carry no observations");
    }
    return {
      customerId,
      selectedUserIds: narrowedUserIds,
      coverage: "incomplete",
      sourceError: sourceError as GoogleDirectorySourceError,
      check: decodedCheck,
      observations: [],
    };
  }

  if (sourceError !== null || observations.length !== narrowedUserIds.length) {
    throw new GooglePayloadError("Complete Google Directory coverage requires all selected observations");
  }

  const decodedObservations = observations.map((item) => decodeObservation(item, customerId));
  const selectedSet = new Set(narrowedUserIds);
  const observedSet = new Set<string>();
  for (const observation of decodedObservations) {
    if (!selectedSet.has(observation.id) || observedSet.has(observation.id)) {
      throw new GooglePayloadError("Observed Google Directory accounts do not match selected roster");
    }
    observedSet.add(observation.id);
  }

  return {
    customerId,
    selectedUserIds: narrowedUserIds,
    coverage: "complete",
    sourceError: null,
    check: decodedCheck,
    observations: decodedObservations,
  };
}

function isIdList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isValidDirectoryId) && new Set(value).size === value.length;
}

function isSourceError(value: unknown): value is GoogleDirectorySourceError | null {
  return value === null || (typeof value === "string" && VALID_SOURCE_ERRORS.has(value));
}

function isPart(value: unknown): value is { satisfied: number; total: number } {
  return (
    isRecord(value)
    && Object.keys(value).length === 2
    && Number.isSafeInteger(value.satisfied)
    && Number.isSafeInteger(value.total)
    && (value.satisfied as number) >= 0
    && (value.satisfied as number) <= (value.total as number)
  );
}

function isScopeList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((scope) => typeof scope === "string" && SCOPE_SET.has(scope));
}

function decodeAdministrator(value: unknown): GoogleAdministrator {
  if (
    !isRecord(value)
    || Object.keys(value).length !== 4
    || !isValidDirectoryId(value.userId)
    || typeof value.superAdmin !== "boolean"
    || typeof value.delegated !== "boolean"
    || typeof value.viaGroup !== "boolean"
  ) {
    throw new GooglePayloadError("Invalid Google administrator");
  }
  return { userId: value.userId, superAdmin: value.superAdmin, delegated: value.delegated, viaGroup: value.viaGroup };
}

function decodeDifference(value: unknown): { userId: string; kind: GoogleRosterDifferenceKind } {
  if (
    !isRecord(value)
    || Object.keys(value).length !== 2
    || !isValidDirectoryId(value.userId)
    || typeof value.kind !== "string"
    || !VALID_DIFFERENCE_KINDS.has(value.kind)
  ) {
    throw new GooglePayloadError("Invalid Google roster difference");
  }
  return { userId: value.userId, kind: value.kind as GoogleRosterDifferenceKind };
}

const ADMIN_RECEIPT_KEYS = [
  "customerId",
  "rosterUserIds",
  "coverage",
  "coverageReasons",
  "sourceErrors",
  "missingScopes",
  "check",
  "enrollment",
  "enforcement",
  "suspendedUserIds",
  "archivedUserIds",
  "administrators",
  "differences",
  "observations",
] as const;

/** A collection of the confirmed administrator roster, with enrollment and enforcement kept apart. */
export function decodeGoogleAdminReceipt(value: unknown): NarrowedGoogleAdminReceipt {
  if (!isRecord(value) || !hasExactKeys(value, ADMIN_RECEIPT_KEYS)) {
    throw new GooglePayloadError("Invalid Google administrator receipt");
  }
  const { customerId, rosterUserIds, coverage, coverageReasons, sourceErrors, missingScopes, check } = value;
  if (
    !isValidDirectoryId(customerId)
    || customerId === "my_customer"
    || !isIdList(rosterUserIds)
    || typeof coverage !== "string"
    || !VALID_COVERAGE.has(coverage)
    || !Array.isArray(coverageReasons)
    || !coverageReasons.every((reason) => typeof reason === "string" && VALID_COVERAGE_REASONS.has(reason))
    || !isRecord(sourceErrors)
    || Object.keys(sourceErrors).length !== 2
    || !isSourceError(sourceErrors.discovery)
    || !isSourceError(sourceErrors.accounts)
    || !isScopeList(missingScopes)
    || !isRecord(check)
    || Object.keys(check).length !== 2
    || check.ruleVersion !== GOOGLE_ADMIN_RULE_VERSION
    || typeof check.outcome !== "string"
    || !VALID_OUTCOMES.has(check.outcome)
    || !isPart(value.enrollment)
    || !isPart(value.enforcement)
    || !isIdList(value.suspendedUserIds)
    || !isIdList(value.archivedUserIds)
    || !Array.isArray(value.administrators)
    || !Array.isArray(value.differences)
    || !Array.isArray(value.observations)
  ) {
    throw new GooglePayloadError("Invalid Google administrator receipt fields");
  }
  // A passing check needs complete coverage: anything else is a payload this screen must not show.
  if (check.outcome === "passed" && coverage !== "complete") {
    throw new GooglePayloadError("A passing Google administrator check must have complete coverage");
  }
  return {
    kind: "administrators",
    customerId,
    rosterUserIds: [...rosterUserIds],
    coverage: coverage as NarrowedGoogleAdminReceipt["coverage"],
    coverageReasons: coverageReasons as GoogleAdminCoverageReason[],
    sourceErrors: { discovery: sourceErrors.discovery, accounts: sourceErrors.accounts },
    missingScopes: [...missingScopes],
    check: { ruleVersion: check.ruleVersion, outcome: check.outcome as GoogleDirectoryOutcome },
    enrollment: { ...value.enrollment },
    enforcement: { ...value.enforcement },
    suspendedUserIds: [...value.suspendedUserIds],
    archivedUserIds: [...value.archivedUserIds],
    administrators: value.administrators.map(decodeAdministrator),
    differences: value.differences.map(decodeDifference),
    observations: value.observations.map((item) => decodeObservation(item, customerId)),
  };
}

/** Whether a run is of the earlier selected-list collection, which has its own export. */
export function isSelectedListRun(run: NarrowedGoogleRecordedRun): run is NarrowedGoogleSelectedListRun {
  return !("kind" in run.receipt);
}

export function decodeGoogleRecordedRun(value: unknown): NarrowedGoogleRecordedRun {
  if (!isRecord(value) || !hasExactKeys(value, GOOGLE_RECORDED_RUN_KEYS)) {
    throw new GooglePayloadError("Invalid Google Directory recorded run");
  }
  const { id, recordedAt, receipt, checkId } = value;
  if (
    !isValidRunId(id)
    || !isTimestamp(recordedAt)
    || (checkId !== null && (typeof checkId !== "string" || checkId.length === 0))
  ) {
    throw new GooglePayloadError("Invalid Google Directory run metadata");
  }
  if (isRecord(receipt) && "rosterUserIds" in receipt) {
    return { id, recordedAt, receipt: decodeGoogleAdminReceipt(receipt), checkId };
  }
  return { id, recordedAt, receipt: decodeGoogleReceipt(receipt), checkId };
}

const REFUSAL_KINDS = new Set(["api_disabled", "scope_missing", "not_authorized", "other"]);

/** A refusal whose service and project are safe to put in a link to Google's console. */
function isReadRefusal(value: unknown): value is GoogleReadRefusal {
  return isRecord(value)
    && typeof value.kind === "string" && REFUSAL_KINDS.has(value.kind)
    && typeof value.service === "string" && /^[a-z0-9.-]{1,100}$/.test(value.service)
    && (value.project === null || (typeof value.project === "string" && /^[0-9]{1,20}$/.test(value.project)));
}

export function decodeGoogleLatestRun(value: unknown): NarrowedGoogleLatestRun {
  if (!isRecord(value) || !hasExactKeys(value, GOOGLE_LATEST_RUN_KEYS)) {
    throw new GooglePayloadError("Invalid Google Workspace latest-run response");
  }
  const { latest, health, refusals } = value;
  if (!isConnectorHealth(health)) {
    throw new GooglePayloadError("Invalid Google Workspace connection health");
  }
  if (!Array.isArray(refusals) || !refusals.every(isReadRefusal)) {
    throw new GooglePayloadError("Invalid Google Workspace read refusals");
  }
  return {
    latest: latest === null ? null : decodeGoogleRecordedRun(latest),
    health,
    refusals,
  };
}

export function decodeGoogleConsentStart(value: unknown): GoogleConsentStartContract {
  if (!isRecord(value) || Object.keys(value).length !== 1 || typeof value.authorizationUrl !== "string") {
    throw new GooglePayloadError("Invalid Google Workspace consent response");
  }
  let parsed: URL;
  try {
    parsed = new URL(value.authorizationUrl);
  } catch {
    throw new GooglePayloadError("Invalid Google OAuth authorization URL");
  }
  if (
    parsed.protocol !== "https:"
    || parsed.hostname !== "accounts.google.com"
    || !parsed.pathname.startsWith("/o/oauth2/")
    || parsed.username !== ""
    || parsed.password !== ""
    || parsed.hash !== ""
  ) {
    throw new GooglePayloadError("Refusing untrusted Google OAuth authorization URL");
  }
  return { authorizationUrl: parsed.toString() };
}

function sameReceipt(left: NarrowedGoogleReceipt, right: NarrowedGoogleReceipt): boolean {
  return (
    left.customerId === right.customerId
    && left.coverage === right.coverage
    && left.sourceError === right.sourceError
    && left.check.ruleVersion === right.check.ruleVersion
    && left.check.outcome === right.check.outcome
    && left.selectedUserIds.length === right.selectedUserIds.length
    && left.selectedUserIds.every((id, index) => id === right.selectedUserIds[index])
    && left.observations.length === right.observations.length
    && left.observations.every((obs, index) => {
      const other = right.observations[index];
      return (
        other !== undefined
        && obs.id === other.id
        && obs.customerId === other.customerId
        && obs.isAdmin === other.isAdmin
        && obs.suspended === other.suspended
        && obs.archived === other.archived
        && obs.isEnrolledIn2Sv === other.isEnrolledIn2Sv
        && obs.isEnforcedIn2Sv === other.isEnforcedIn2Sv
      );
    })
  );
}

async function readBoundedBytes(response: Response): Promise<Uint8Array<ArrayBuffer>> {
  const reader = response.body?.getReader();
  if (!reader) {
    throw new GoogleExportIntegrityError("Missing Google Directory export body");
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > GOOGLE_EXPORT_MAX_BYTES) {
        void reader.cancel().catch(() => undefined);
        throw new GoogleExportIntegrityError("Google Directory export exceeds 64 KiB limit");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

async function computeSha256Header(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `sha256:${hex}`;
}

function verifyExportBundleText(
  text: string,
  expectedWorkspaceId: string,
  expectedRun: NarrowedGoogleSelectedListRun,
): GoogleDirectoryExportContract {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new GoogleExportIntegrityError("Invalid JSON in Google Directory export");
  }
  if (!isRecord(raw) || Object.keys(raw).length !== 5) {
    throw new GoogleExportIntegrityError("Unexpected fields in Google Directory export bundle");
  }

  const { format, workspaceId, runId, recordedAt, receipt } = raw;
  if (
    format !== GOOGLE_DIRECTORY_EXPORT_FORMAT
    || !isValidId(workspaceId)
    || workspaceId !== expectedWorkspaceId
    || !isValidRunId(runId)
    || runId !== expectedRun.id
    || !isTimestamp(recordedAt)
    || Date.parse(recordedAt) !== Date.parse(expectedRun.recordedAt)
  ) {
    throw new GoogleExportIntegrityError("Exported Google Directory bundle does not match requested run scope");
  }

  let decodedReceipt: NarrowedGoogleReceipt;
  try {
    decodedReceipt = decodeGoogleReceipt(receipt);
  } catch {
    throw new GoogleExportIntegrityError("Exported Google Directory receipt failed replay validation");
  }

  if (!sameReceipt(decodedReceipt, expectedRun.receipt)) {
    throw new GoogleExportIntegrityError("Exported Google Directory receipt does not match recorded run");
  }

  let observedFieldCount = 0;
  for (const token of text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)) {
    if (token[1] !== undefined) observedFieldCount += 1;
  }
  const expectedFieldCount = 5 + 6 + 2 + decodedReceipt.observations.length * 7;
  if (observedFieldCount !== expectedFieldCount) {
    throw new GoogleExportIntegrityError("Duplicate keys detected in Google Directory export bundle");
  }

  return raw as GoogleDirectoryExportContract;
}

export async function loadLatestGoogleWorkspaceRun(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<NarrowedGoogleLatestRun> {
  if (!isValidOperatorAccess(access)) {
    throw new ApiError(404);
  }
  const response = await fetch(LATEST_PATH, {
    method: "GET",
    mode: "same-origin",
    credentials: "same-origin",
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    throw new ApiError(response.status);
  }
  const mime = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  if (mime !== "application/json") {
    throw new GooglePayloadError("Expected JSON from Google Workspace latest endpoint");
  }
  return decodeGoogleLatestRun(await response.json());
}

export async function startGoogleWorkspaceConsent(
  access: WorkspaceAccess,
  choice: GoogleConsentRequest,
  signal: AbortSignal,
): Promise<GoogleConsentStartContract> {
  if (!isValidOperatorAccess(access)) {
    throw new ApiError(404);
  }
  const response = await fetch(START_PATH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(choice),
    mode: "same-origin",
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal,
  });
  if (!response.ok) {
    throw new ApiError(response.status);
  }
  const mime = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  if (mime !== "application/json") {
    throw new GooglePayloadError("Expected JSON from Google Workspace consent start endpoint");
  }
  return decodeGoogleConsentStart(await response.json());
}

export async function exportGoogleDirectoryRun(
  access: WorkspaceAccess,
  expectedRun: NarrowedGoogleSelectedListRun,
  signal: AbortSignal,
): Promise<VerifiedGoogleDirectoryExport> {
  if (!isValidOperatorAccess(access) || !isValidRunId(expectedRun.id)) {
    throw new ApiError(404);
  }
  const response = await fetch(
    `/api/connectors/google-workspace/runs/${encodeURIComponent(expectedRun.id)}/export`,
    {
      method: "POST",
      mode: "same-origin",
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
      signal,
    },
  );
  if (!response.ok) {
    throw new ApiError(response.status);
  }

  const mime = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  const disposition = response.headers.get("content-disposition");
  const expectedSha256 = response.headers.get("x-content-sha256")?.trim() ?? "";

  if (
    response.status !== 200
    || mime !== "application/json"
    || !SHA256_HEADER_PATTERN.test(expectedSha256)
    || (disposition !== null
      && disposition !== `attachment; filename="${GOOGLE_DIRECTORY_EXPORT_FILENAME}"`
      && disposition !== `attachment; filename=${GOOGLE_DIRECTORY_EXPORT_FILENAME}`
      && disposition !== `attachment; filename="${GOOGLE_DIRECTORY_EXPORT_FILENAME}"; filename*=UTF-8''${encodeURIComponent(GOOGLE_DIRECTORY_EXPORT_FILENAME)}`)
  ) {
    throw new GoogleExportIntegrityError("Missing or invalid Google Directory export headers");
  }

  const bytes = await readBoundedBytes(response);
  signal.throwIfAborted();

  const actualSha256 = await computeSha256Header(bytes);
  if (actualSha256 !== expectedSha256) {
    throw new GoogleExportIntegrityError("X-Content-SHA256 header does not match exported bytes");
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new GoogleExportIntegrityError("Invalid UTF-8 in Google Directory export");
  }

  const verifiedBundle = verifyExportBundleText(text, access.workspaceId, expectedRun);
  signal.throwIfAborted();

  return {
    blob: new Blob([bytes], { type: "application/json" }),
    filename: GOOGLE_DIRECTORY_EXPORT_FILENAME,
    sha256: actualSha256,
    runId: verifiedBundle.runId,
    workspaceId: verifiedBundle.workspaceId,
  };
}

function decodeSchedule(value: unknown): GoogleWorkspaceStatus["schedule"] {
  if (value === null) return null;
  if (
    !isRecord(value)
    || Object.keys(value).length !== 3
    || typeof value.enabled !== "boolean"
    || !Number.isSafeInteger(value.intervalHours)
    || (value.nextRunAt !== null && !isTimestamp(value.nextRunAt))
  ) {
    throw new GooglePayloadError("Invalid Google Workspace schedule");
  }
  return { enabled: value.enabled, intervalHours: value.intervalHours as number, nextRunAt: value.nextRunAt };
}

function decodeGrant(value: unknown): GoogleWorkspaceStatus["grant"] {
  if (value === null) return null;
  if (
    !isRecord(value)
    || Object.keys(value).length !== 3
    || !isTimestamp(value.consentedAt)
    || !isRecord(value.consentedBy)
    || !isPersonOf(value.consentedBy, typeof value.consentedBy.id === "string" ? value.consentedBy.id : null)
    || !isScopeList(value.grantedScopes)
  ) {
    throw new GooglePayloadError("Invalid Google Workspace grant");
  }
  return { consentedAt: value.consentedAt, consentedBy: value.consentedBy, grantedScopes: [...value.grantedScopes] };
}

const ROSTER_STATES: ReadonlySet<string> = new Set(["expected", "excluded", "removed"]);

function isNullableNonEmptyString(value: unknown): value is string | null {
  return value === null || isNonEmptyString(value);
}

function decodeRoles(value: unknown): GoogleAdministratorRoles {
  if (
    !isRecord(value)
    || Object.keys(value).length !== 3
    || typeof value.superAdmin !== "boolean"
    || typeof value.delegated !== "boolean"
    || typeof value.viaGroup !== "boolean"
  ) {
    throw new GooglePayloadError("Invalid Google administrator roles");
  }
  return { superAdmin: value.superAdmin, delegated: value.delegated, viaGroup: value.viaGroup };
}

const RECORDED_DECISIONS: ReadonlySet<string> = new Set(["added", "removed", "excluded", "returned"]);
const NEW_CAUSES: ReadonlySet<string> = new Set(["became_administrator", "roles_changed", "returned", "found_at_upgrade"]);

function decodeDecisionHistory(value: unknown): GoogleRosterDecisionEntry[] {
  if (!Array.isArray(value)) throw new GooglePayloadError("Invalid Google roster decisions");
  return value.map((record: unknown) => {
    if (
      !isRecord(record)
      || Object.keys(record).length !== 4
      || typeof record.decision !== "string"
      || !RECORDED_DECISIONS.has(record.decision)
      || typeof record.reason !== "string"
      || record.reason.length === 0
      || !isTimestamp(record.decidedAt)
      || !isRecord(record.decidedBy)
      || !isPersonOf(record.decidedBy, typeof record.decidedBy.id === "string" ? record.decidedBy.id : null)
    ) {
      throw new GooglePayloadError("Invalid Google roster decision");
    }
    return {
      decision: record.decision as GoogleRosterDecisionEntry["decision"],
      reason: record.reason,
      decidedAt: record.decidedAt,
      decidedBy: record.decidedBy as GoogleRosterDecisionEntry["decidedBy"],
    };
  });
}

function decodeRosterEntry(value: unknown): GoogleRosterEntry {
  if (
    !isRecord(value)
    || Object.keys(value).length !== 9
    || !isValidDirectoryId(value.userId)
    || !isNullableNonEmptyString(value.email)
    || !isNullableNonEmptyString(value.name)
    || typeof value.state !== "string"
    || !ROSTER_STATES.has(value.state)
    || (value.state === "excluded") === (value.excludedRoles === null)
    || !isTimestamp(value.decidedAt)
    || (value.decidedBy !== null
      && !(isRecord(value.decidedBy)
        && isPersonOf(value.decidedBy, typeof value.decidedBy.id === "string" ? value.decidedBy.id : null)))
    || (value.reason !== null && typeof value.reason !== "string")
    || (value.state !== "expected" && value.reason === null)
  ) {
    throw new GooglePayloadError("Invalid Google roster entry");
  }
  return {
    userId: value.userId,
    email: value.email,
    name: value.name,
    state: value.state as GoogleRosterEntry["state"],
    excludedRoles: value.excludedRoles === null ? null : decodeRoles(value.excludedRoles),
    decidedAt: value.decidedAt,
    decidedBy: value.decidedBy as GoogleRosterEntry["decidedBy"],
    reason: value.reason,
    decisions: decodeDecisionHistory(value.decisions),
  };
}

function decodeDifferenceView(value: unknown): GoogleRosterDifferenceView {
  if (
    !isRecord(value)
    || Object.keys(value).length !== 8
    || !isNullableNonEmptyString(value.email)
    || !isNullableNonEmptyString(value.name)
    || (value.cause !== null && (typeof value.cause !== "string" || !NEW_CAUSES.has(value.cause)))
    || (value.kind === "new") === (value.cause === null)
  ) {
    throw new GooglePayloadError("Invalid Google roster difference");
  }
  const { userId, kind } = decodeDifference({ userId: value.userId, kind: value.kind });
  const administrator = value.administrator === null ? null : decodeAdministrator(value.administrator);
  const exclusion = value.exclusion === null ? null : decodeRosterEntry(value.exclusion);
  if (
    (administrator !== null && administrator.userId !== userId)
    || (exclusion !== null && (exclusion.userId !== userId || exclusion.state !== "excluded"))
  ) {
    throw new GooglePayloadError("Google roster difference names another administrator");
  }
  return {
    userId,
    email: value.email,
    name: value.name,
    kind,
    administrator,
    exclusion,
    cause: value.cause as GoogleRosterDifferenceView["cause"],
    decisions: decodeDecisionHistory(value.decisions),
  };
}

/** The connection, schedule and roster of the workspace's Google Workspace connector. */
export function decodeGoogleWorkspaceStatus(value: unknown): GoogleWorkspaceStatus {
  if (!isRecord(value) || Object.keys(value).length !== 9) {
    throw new GooglePayloadError("Invalid Google Workspace status");
  }
  const { unattended, requestedScopes, missingScopes, health, roster, runRequested, suggestsVendors } = value;
  if (
    typeof runRequested !== "boolean"
    || typeof suggestsVendors !== "boolean"
    || (unattended !== "available" && unattended !== "not_set_up")
    || !isScopeList(requestedScopes)
    || !isScopeList(missingScopes)
    || typeof health !== "string"
    || !VALID_HEALTH.has(health)
    || !isRecord(roster)
    || Object.keys(roster).length !== 4
    || !Array.isArray(roster.entries)
    || !Array.isArray(roster.differences)
    || (roster.seededAt !== null && !isTimestamp(roster.seededAt))
    || (roster.discoveredAt !== null && !isTimestamp(roster.discoveredAt))
  ) {
    throw new GooglePayloadError("Invalid Google Workspace status fields");
  }
  return {
    unattended,
    requestedScopes: [...requestedScopes],
    grant: decodeGrant(value.grant),
    missingScopes: [...missingScopes],
    suggestsVendors,
    health: health as GoogleWorkspaceStatus["health"],
    schedule: decodeSchedule(value.schedule),
    runRequested,
    roster: {
      entries: roster.entries.map(decodeRosterEntry),
      differences: roster.differences.map(decodeDifferenceView),
      seededAt: roster.seededAt,
      discoveredAt: roster.discoveredAt,
    },
  };
}

async function requestJson(
  access: WorkspaceAccess,
  path: string,
  method: "GET" | "POST" | "PUT",
  signal: AbortSignal,
  body?: object,
): Promise<unknown> {
  if (!isValidOperatorAccess(access)) {
    throw new ApiError(404);
  }
  const response = await fetch(path, {
    method,
    mode: "same-origin",
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
    signal,
  });
  if (!response.ok) {
    throw new ApiError(response.status);
  }
  const mime = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  if (mime !== "application/json") {
    throw new GooglePayloadError("Expected JSON from the Google Workspace connector");
  }
  return response.json();
}

export async function loadGoogleWorkspaceStatus(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<GoogleWorkspaceStatus> {
  return decodeGoogleWorkspaceStatus(await requestJson(access, STATUS_PATH, "GET", signal));
}

export async function saveGoogleWorkspaceSchedule(
  access: WorkspaceAccess,
  schedule: { enabled: boolean; intervalHours: number },
  signal: AbortSignal,
): Promise<GoogleWorkspaceStatus> {
  return decodeGoogleWorkspaceStatus(await requestJson(access, SCHEDULE_PATH, "PUT", signal, schedule));
}

/** Asks the server to run a collection under the stored grant; it starts within its next poll. */
export async function requestGoogleWorkspaceRun(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<GoogleWorkspaceStatus> {
  return decodeGoogleWorkspaceStatus(await requestJson(access, RUN_PATH, "POST", signal));
}

export async function decideGoogleRosterDifference(
  access: WorkspaceAccess,
  userId: string,
  decision: { decision: GoogleRosterDecision; reason: string; shownRoles: GoogleAdministratorRoles | null },
  signal: AbortSignal,
): Promise<GoogleWorkspaceStatus> {
  if (!isValidDirectoryId(userId)) throw new ApiError(404);
  return decodeGoogleWorkspaceStatus(
    await requestJson(access, `${ROSTER_PATH}/${encodeURIComponent(userId)}`, "POST", signal, decision),
  );
}

export async function disconnectGoogleWorkspace(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<{ revokedAtGoogle: boolean; status: GoogleWorkspaceStatus }> {
  const payload = await requestJson(access, DISCONNECT_PATH, "POST", signal);
  if (!isRecord(payload) || Object.keys(payload).length !== 2 || typeof payload.revokedAtGoogle !== "boolean") {
    throw new GooglePayloadError("Invalid Google Workspace disconnect response");
  }
  return { revokedAtGoogle: payload.revokedAtGoogle, status: decodeGoogleWorkspaceStatus(payload.status) };
}
