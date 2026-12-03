import { ApiError, type WorkspaceAccess } from "../api";
import type {
  GoogleConsentStartContract,
  GoogleDirectoryEvaluation,
  GoogleDirectoryExportContract,
  GoogleDirectoryObservation,
  GoogleDirectoryOutcome,
  GoogleDirectorySourceError,
  GoogleLatestRunContract,
  NarrowedGoogleLatestRun,
  NarrowedGoogleReceipt,
  NarrowedGoogleRecordedRun,
  VerifiedGoogleDirectoryExport,
} from "./types";

export const GOOGLE_DIRECTORY_RULE_VERSION = "google-workspace.selected-super-admin-2sv@1";
export const GOOGLE_DIRECTORY_READ_SCOPE = "https://www.googleapis.com/auth/admin.directory.user.readonly";
export const GOOGLE_DIRECTORY_CALLBACK_PATH = "/api/connectors/google-workspace/callback";
export const GOOGLE_DIRECTORY_EXPORT_FORMAT = "open-compliance.google-directory-run.v1";
export const GOOGLE_DIRECTORY_EXPORT_FILENAME = "google-directory-run.json" as const;

const LATEST_PATH = "/api/connectors/google-workspace/latest";
const START_PATH = "/api/connectors/google-workspace/start";
const MAX_EXPORT_BYTES = 64 * 1024;
const MAX_SELECTED_ACCOUNTS = 25;
const MAX_ID_LENGTH = 128;
const MAX_SIGNED_I64 = 9_223_372_036_854_775_807n;
const SHA256_HEADER_PATTERN = /^sha256:[0-9a-f]{64}$/;
const WORKSPACE_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;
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
]);

export const SOURCE_ERROR_DESCRIPTIONS: Record<GoogleDirectorySourceError, string> = {
  configuration: "Invalid Google Workspace collection scope.",
  authentication: "Google Directory authentication failed.",
  scope_denied: "Google Directory did not grant access to the selected account.",
  rate_limited: "Google Directory rate limited the collection.",
  unavailable: "Google Directory collection is unavailable.",
  invalid_response: "Google Directory returned invalid or out-of-scope account data.",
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

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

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

function isValidTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isValidOperatorAccess(access: WorkspaceAccess): boolean {
  return (
    access.role === "operator"
    && access.workspaceId !== "demo"
    && WORKSPACE_ID_PATTERN.test(access.workspaceId)
  );
}

export function evaluateDirectoryObservations(
  customerId: string,
  selectedUserIds: readonly string[],
  observations: readonly GoogleDirectoryObservation[],
): GoogleDirectoryOutcome {
  const expectedSet = new Set(selectedUserIds);
  const seen = new Set<string>();
  const completeEligible =
    observations.length === selectedUserIds.length
    && observations.every(
      (account) =>
        account.customerId === customerId
        && expectedSet.has(account.id)
        && !seen.has(account.id)
        && Boolean(seen.add(account.id))
        && account.isAdmin
        && !account.suspended
        && !account.archived,
    );

  if (!completeEligible) {
    return "insufficient_evidence";
  }
  return observations.every((account) => account.isEnrolledIn2Sv && account.isEnforcedIn2Sv)
    ? "passed"
    : "failed";
}

function decodeObservation(
  value: unknown,
  expectedCustomerId: string,
): GoogleDirectoryObservation {
  if (!isPlainRecord(value) || Object.keys(value).length !== 7) {
    throw new GooglePayloadError("Invalid Google Directory account observation");
  }
  const { id, customerId, isAdmin, suspended, archived, isEnrolledIn2Sv, isEnforcedIn2Sv } = value;
  if (
    !isValidDirectoryId(id)
    || !isValidDirectoryId(customerId)
    || customerId !== expectedCustomerId
    || typeof isAdmin !== "boolean"
    || typeof suspended !== "boolean"
    || typeof archived !== "boolean"
    || typeof isEnrolledIn2Sv !== "boolean"
    || typeof isEnforcedIn2Sv !== "boolean"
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
  };
}

function decodeEvaluation(value: unknown): GoogleDirectoryEvaluation {
  if (!isPlainRecord(value) || Object.keys(value).length !== 2) {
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
  if (!isPlainRecord(value) || Object.keys(value).length !== 6) {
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
    if (
      sourceError === null
      || observations.length !== 0
      || decodedCheck.outcome !== "insufficient_evidence"
    ) {
      throw new GooglePayloadError("Incomplete Google Directory coverage cannot report observations or pass");
    }
    return {
      customerId,
      selectedUserIds: narrowedUserIds,
      coverage: "incomplete",
      sourceError: sourceError as GoogleDirectorySourceError,
      check: {
        ruleVersion: decodedCheck.ruleVersion,
        outcome: "insufficient_evidence",
      },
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

  const expectedOutcome = evaluateDirectoryObservations(
    customerId,
    narrowedUserIds,
    decodedObservations,
  );
  if (decodedCheck.outcome !== expectedOutcome) {
    throw new GooglePayloadError("Recorded Google Directory outcome does not match observed 2SV flags");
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

export function decodeGoogleRecordedRun(value: unknown): NarrowedGoogleRecordedRun {
  if (!isPlainRecord(value) || Object.keys(value).length !== 3) {
    throw new GooglePayloadError("Invalid Google Directory recorded run");
  }
  const { id, recordedAt, receipt } = value;
  if (!isValidRunId(id) || !isValidTimestamp(recordedAt)) {
    throw new GooglePayloadError("Invalid Google Directory run metadata");
  }
  return {
    id,
    recordedAt,
    receipt: decodeGoogleReceipt(receipt),
  };
}

export function decodeGoogleLatestRun(value: unknown): NarrowedGoogleLatestRun {
  if (!isPlainRecord(value) || Object.keys(value).length !== 1 || !("latest" in value)) {
    throw new GooglePayloadError("Invalid Google Workspace latest-run response");
  }
  const contractValue = value as GoogleLatestRunContract;
  if (contractValue.latest === null) {
    return { latest: null };
  }
  return {
    latest: decodeGoogleRecordedRun(contractValue.latest),
  };
}

export function decodeGoogleConsentStart(value: unknown): GoogleConsentStartContract {
  if (!isPlainRecord(value) || Object.keys(value).length !== 1 || typeof value.authorizationUrl !== "string") {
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
      if (total > MAX_EXPORT_BYTES) {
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
  expectedRun: NarrowedGoogleRecordedRun,
): GoogleDirectoryExportContract {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new GoogleExportIntegrityError("Invalid JSON in Google Directory export");
  }
  if (!isPlainRecord(raw) || Object.keys(raw).length !== 5) {
    throw new GoogleExportIntegrityError("Unexpected fields in Google Directory export bundle");
  }

  const { format, workspaceId, runId, recordedAt, receipt } = raw;
  if (
    format !== GOOGLE_DIRECTORY_EXPORT_FORMAT
    || typeof workspaceId !== "string"
    || !WORKSPACE_ID_PATTERN.test(workspaceId)
    || workspaceId !== expectedWorkspaceId
    || !isValidRunId(runId)
    || runId !== expectedRun.id
    || !isValidTimestamp(recordedAt)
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
  signal: AbortSignal,
): Promise<GoogleConsentStartContract> {
  if (!isValidOperatorAccess(access)) {
    throw new ApiError(404);
  }
  const response = await fetch(START_PATH, {
    method: "POST",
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
  expectedRun: NarrowedGoogleRecordedRun,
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
      && disposition !== `attachment; filename=${GOOGLE_DIRECTORY_EXPORT_FILENAME}`)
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
