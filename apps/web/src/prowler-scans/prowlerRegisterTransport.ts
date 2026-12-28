import { formatNumber } from "../i18n";
import { fileScanRefusal } from "../shared/fileScan";
import { translate } from "../i18n/securityOperations";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { ApiError, isServerBusyError } from "../shared/apiError";
import { isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import { CUSTOM_RULE_ID_MAX, EVIDENCE_OBJECT_MAX_BYTES, ID_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { accountSourceLabel, decodeScopeAssessment } from "./prowlerShared";

export { accountSourceLabel, decodeScopeAssessment };

export type ProwlerAccountSource = components["schemas"]["ProwlerAccountSource"];
export type ProwlerImportSettings = components["schemas"]["ProwlerImportSettings"];
export type ProwlerSupportedRelease = components["schemas"]["ProwlerSupportedRelease"];
export type UpdateProwlerImportSettingsRequest = components["schemas"]["UpdateProwlerImportSettingsRequest"];
export type ProwlerScanImportSummary = components["schemas"]["ProwlerScanImportSummary"];
export type ProwlerScanImportResponse = components["schemas"]["ProwlerScanImportResponse"];
export type ProwlerCatalogCheckView = components["schemas"]["ProwlerCatalogCheckView"];
export type ProwlerCatalogMatchedControl = components["schemas"]["ProwlerCatalogMatchedControl"];
export type ProwlerImportErrorBody = components["schemas"]["ProwlerImportErrorBody"];
export type ProwlerCheckScope = components["schemas"]["ProwlerCheckScope"];
export type ProwlerFrameworkSuggestionCounts = components["schemas"]["ProwlerFrameworkSuggestionCounts"];

type ListImportsPath = paths["/api/prowler-imports"]["get"];
type SettingsPath = paths["/api/prowler-imports/settings"]["get"];
type CatalogPath = paths["/api/prowler-imports/catalog"]["get"];
export type ProwlerImportsListReply = ListImportsPath["responses"][200]["content"]["application/json"];
export type ProwlerSettingsReply = SettingsPath["responses"][200]["content"]["application/json"];
export type ProwlerCatalogReply = CatalogPath["responses"][200]["content"]["application/json"];

const IMPORTS_PATH = "/api/prowler-imports";
const SETTINGS_PATH = "/api/prowler-imports/settings";
const CATALOG_PATH = "/api/prowler-imports/catalog";

/** Exact 46 documented AWS regional endpoints accepted by `PUT /api/prowler-imports/settings`. */
export const DOCUMENTED_AWS_REGIONS = [
  "af-south-1",
  "ap-east-1",
  "ap-east-2",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-south-2",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-southeast-3",
  "ap-southeast-4",
  "ap-southeast-5",
  "ap-southeast-6",
  "ap-southeast-7",
  "ca-central-1",
  "ca-west-1",
  "cn-north-1",
  "cn-northwest-1",
  "eu-central-1",
  "eu-central-2",
  "eu-isoe-west-1",
  "eu-north-1",
  "eu-south-1",
  "eu-south-2",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "eusc-de-east-1",
  "il-central-1",
  "me-central-1",
  "me-south-1",
  "mx-central-1",
  "sa-east-1",
  "us-east-1",
  "us-east-2",
  "us-gov-east-1",
  "us-gov-west-1",
  "us-iso-east-1",
  "us-iso-west-1",
  "us-isob-east-1",
  "us-isob-west-1",
  "us-isof-east-1",
  "us-isof-south-1",
  "us-west-1",
  "us-west-2",
] as const;

const AWS_ACCOUNT_ID_RE = /^[0-9]{12}$/;
const PROWLER_CHECK_ID_RE = new RegExp(`^[a-z0-9_]{1,${CUSTOM_RULE_ID_MAX}}$`);
const PROWLER_SERVICE_RE = new RegExp(`^[a-z0-9_-]{1,${ID_MAX}}$`);
const ACCOUNT_SOURCES = new Set<ProwlerAccountSource>(["aws_connector", "prowler_settings", "unconfigured"]);
const CHECK_SCOPES = new Set<ProwlerCheckScope>(["global", "regional"]);

export function validAwsAccountId(value: string): boolean {
  return AWS_ACCOUNT_ID_RE.test(value.trim());
}

export function validProwlerCheckId(value: string): boolean {
  return PROWLER_CHECK_ID_RE.test(value.trim());
}

export function validProwlerServiceName(value: string): boolean {
  return PROWLER_SERVICE_RE.test(value.trim());
}

export class ProwlerRegisterApiError extends ApiError {
  constructor(
    status: number,
    code?: string,
    readonly body?: Partial<ProwlerImportErrorBody> | null,
  ) {
    super(status, code, body);
    this.name = "ProwlerRegisterApiError";
  }
}

export const prowlerRegisterKeys = {
  all: (access: WorkspaceAccess) => ["prowler-scans", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...prowlerRegisterKeys.all(access), "list"] as const,
  listPage: (access: WorkspaceAccess, after: string | null) =>
    [...prowlerRegisterKeys.lists(access), after ?? "first"] as const,
  settings: (access: WorkspaceAccess) => [...prowlerRegisterKeys.all(access), "settings"] as const,
  catalog: (access: WorkspaceAccess) => [...prowlerRegisterKeys.all(access), "catalog"] as const,
};

function failDecode(context: string): never {
  throw new Error(`Invalid Prowler import response: ${context}`);
}

function asRecord(value: unknown, context: string): Record<string, unknown> {
  if (!isRecord(value)) failDecode(context);
  return value;
}

function asString(value: unknown, context: string): string {
  if (typeof value !== "string") failDecode(context);
  return value;
}

function asNullableString(value: unknown, context: string): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") failDecode(context);
  return value;
}

function asBoolean(value: unknown, context: string): boolean {
  if (typeof value !== "boolean") failDecode(context);
  return value;
}

function asCount(value: unknown, context: string): number {
  if (!isNonNegativeSafeInteger(value)) failDecode(context);
  return value;
}

function asStringArray(value: unknown, context: string): string[] {
  if (!Array.isArray(value) || !value.every((entry) => typeof entry === "string")) {
    failDecode(context);
  }
  return [...value];
}

function asAccountSource(value: unknown, context: string): ProwlerAccountSource {
  if (typeof value !== "string" || !ACCOUNT_SOURCES.has(value as ProwlerAccountSource)) {
    failDecode(context);
  }
  return value as ProwlerAccountSource;
}

function assertSameScope(actual: WorkspaceAccess, expected: WorkspaceAccess) {
  if (!sameMemberScope(actual, expected)) {
    throw new ControlScopeError("Prowler response did not match the signed-in workspace session.");
  }
}

function decodeSupportedRelease(value: unknown, context: string): ProwlerSupportedRelease {
  const row = asRecord(value, context);
  return {
    version: asString(row.version, `${context}.version`),
    releaseDate: asString(row.releaseDate, `${context}.releaseDate`),
    ocsfVersion: asString(row.ocsfVersion, `${context}.ocsfVersion`),
    releaseNotesUrl: asString(row.releaseNotesUrl, `${context}.releaseNotesUrl`),
    reportingDocsUrl: asString(row.reportingDocsUrl, `${context}.reportingDocsUrl`),
    mutelistDocsUrl: asString(row.mutelistDocsUrl, `${context}.mutelistDocsUrl`),
    ocsfSchemaUrl: asString(row.ocsfSchemaUrl, `${context}.ocsfSchemaUrl`),
  };
}

function decodeSupportedReleases(value: unknown, context: string): ProwlerSupportedRelease[] {
  if (!Array.isArray(value)) failDecode(context);
  return value.map((entry, index) => decodeSupportedRelease(entry, `${context}[${index}]`));
}

export function decodeProwlerScanSummary(value: unknown, context = "import"): ProwlerScanImportSummary {
  const row = asRecord(value, context);
  return {
    id: asString(row.id, `${context}.id`),
    sourceDigest: asString(row.sourceDigest, `${context}.sourceDigest`),
    sourceSizeBytes: asCount(row.sourceSizeBytes, `${context}.sourceSizeBytes`),
    fileName: asString(row.fileName, `${context}.fileName`),
    scannerVersion: asString(row.scannerVersion, `${context}.scannerVersion`),
    ocsfSchemaVersion: asString(row.ocsfSchemaVersion, `${context}.ocsfSchemaVersion`),
    accountId: asString(row.accountId, `${context}.accountId`),
    accountSource: asAccountSource(row.accountSource, `${context}.accountSource`),
    observedFrom: asString(row.observedFrom, `${context}.observedFrom`),
    observedAt: asString(row.observedAt, `${context}.observedAt`),
    findingCount: asCount(row.findingCount, `${context}.findingCount`),
    passedCount: asCount(row.passedCount, `${context}.passedCount`),
    failedCount: asCount(row.failedCount, `${context}.failedCount`),
    mutedCount: asCount(row.mutedCount, `${context}.mutedCount`),
    insufficientEvidenceCount: asCount(row.insufficientEvidenceCount, `${context}.insufficientEvidenceCount`),
    expectedChecks: asStringArray(row.expectedChecks, `${context}.expectedChecks`),
    expectedRegions: asStringArray(row.expectedRegions, `${context}.expectedRegions`),
    expectedServices: asStringArray(row.expectedServices, `${context}.expectedServices`),
    importedByMemberId: asString(row.importedByMemberId, `${context}.importedByMemberId`),
    importedAt: asString(row.importedAt, `${context}.importedAt`),
    isLatestByObservationTime: asBoolean(row.isLatestByObservationTime, `${context}.isLatestByObservationTime`),
    supersededByScanId: asNullableString(row.supersededByScanId, `${context}.supersededByScanId`),
  };
}

function decodeImportSettings(value: unknown, context = "settings"): ProwlerImportSettings {
  const row = asRecord(value, context);
  return {
    expectedAccountId: asNullableString(row.expectedAccountId, `${context}.expectedAccountId`),
    accountSource: asAccountSource(row.accountSource, `${context}.accountSource`),
    configuredAwsConnectorAccountId: asNullableString(
      row.configuredAwsConnectorAccountId,
      `${context}.configuredAwsConnectorAccountId`,
    ),
    declaredAccountId: asNullableString(row.declaredAccountId, `${context}.declaredAccountId`),
    accountLocked: asBoolean(row.accountLocked, `${context}.accountLocked`),
    expectedChecks: asStringArray(row.expectedChecks, `${context}.expectedChecks`),
    expectedRegions: asStringArray(row.expectedRegions, `${context}.expectedRegions`),
    expectedServices: asStringArray(row.expectedServices, `${context}.expectedServices`),
    updatedByMemberId: asNullableString(row.updatedByMemberId, `${context}.updatedByMemberId`),
    updatedAt: asNullableString(row.updatedAt, `${context}.updatedAt`),
  };
}

function decodeSuggestionCounts(value: unknown, context: string): ProwlerFrameworkSuggestionCounts {
  const row = asRecord(value, context);
  return {
    total: asCount(row.total, `${context}.total`),
    pending: asCount(row.pending, `${context}.pending`),
    confirmed: asCount(row.confirmed, `${context}.confirmed`),
    dismissed: asCount(row.dismissed, `${context}.dismissed`),
  };
}

function decodeCatalogCheck(value: unknown, context: string): ProwlerCatalogCheckView {
  const row = asRecord(value, context);
  const scopeKind = asString(row.scopeKind, `${context}.scopeKind`);
  if (!CHECK_SCOPES.has(scopeKind as ProwlerCheckScope)) {
    failDecode(`${context}.scopeKind`);
  }
  const matchedControlsRaw = row.matchedControls;
  if (!Array.isArray(matchedControlsRaw)) failDecode(`${context}.matchedControls`);
  const matchedControls: ProwlerCatalogMatchedControl[] = matchedControlsRaw.map((entry, idx) => {
    const item = asRecord(entry, `${context}.matchedControls[${idx}]`);
    return {
      controlId: asString(item.controlId, `${context}.matchedControls[${idx}].controlId`),
      title: asString(item.title, `${context}.matchedControls[${idx}].title`),
    };
  });
  return {
    prowlerCheckId: asString(row.prowlerCheckId, `${context}.prowlerCheckId`),
    service: asString(row.service, `${context}.service`),
    scopeKind: scopeKind as ProwlerCheckScope,
    minProwlerVersion: asString(row.minProwlerVersion, `${context}.minProwlerVersion`),
    catalogRuleId: asNullableString(row.catalogRuleId, `${context}.catalogRuleId`),
    catalogRuleVersion: asNullableString(row.catalogRuleVersion, `${context}.catalogRuleVersion`),
    matchedControls,
  };
}

function decodeErrorPayload(value: unknown): Partial<ProwlerImportErrorBody> | null {
  if (!isRecord(value)) return null;
  return {
    ...(typeof value.error === "string" ? { error: value.error as ProwlerImportErrorBody["error"] } : {}),
    ...(typeof value.maxBytes === "number" && Number.isFinite(value.maxBytes) ? { maxBytes: value.maxBytes } : {}),
    ...(typeof value.reportVersion === "string" ? { reportVersion: value.reportVersion } : {}),
    ...(typeof value.supportedRange === "string" ? { supportedRange: value.supportedRange } : {}),
    ...(Array.isArray(value.supportedVersions) && value.supportedVersions.every((v) => typeof v === "string")
      ? { supportedVersions: value.supportedVersions }
      : {}),
    ...(typeof value.reportProvider === "string" ? { reportProvider: value.reportProvider } : {}),
    ...(typeof value.reportAccountId === "string" ? { reportAccountId: value.reportAccountId } : {}),
    ...(typeof value.expectedAccountId === "string" ? { expectedAccountId: value.expectedAccountId } : {}),
    ...(typeof value.detail === "string" ? { detail: value.detail } : {}),
  };
}

async function readError(response: Response): Promise<ProwlerRegisterApiError> {
  let payload: Partial<ProwlerImportErrorBody> | null = null;
  try {
    payload = decodeErrorPayload(await response.json());
  } catch {
    payload = null;
  }
  return new ProwlerRegisterApiError(response.status, payload?.error, payload);
}

/** Lists imported Prowler scans newest-first (`GET /api/prowler-imports`), supporting cursor paging. */
export async function listProwlerScans(
  access: WorkspaceAccess,
  after: string | null,
  signal?: AbortSignal,
): Promise<ProwlerImportsListReply> {
  const params = new URLSearchParams();
  if (after) params.set("after", after);
  const query = params.toString();
  const url = query ? `${IMPORTS_PATH}?${query}` : IMPORTS_PATH;
  const response = await fetch(url, { signal: withRequestTimeout(signal), cache: "no-store" });
  if (!response.ok) throw await readError(response);
  const raw = asRecord(await response.json(), "scanPage");
  const decodedAccess = decodeWorkspaceAccess(raw.access);
  assertSameScope(decodedAccess, access);
  if (!Array.isArray(raw.imports)) failDecode("scanPage.imports");
  return {
    access: decodedAccess as ProwlerImportsListReply["access"],
    imports: raw.imports.map((entry, index) => decodeProwlerScanSummary(entry, `scanPage.imports[${index}]`)),
    nextAfter: asNullableString(raw.nextAfter, "scanPage.nextAfter"),
  };
}

/** Reads workspace Prowler import settings, expected account resolution, and supported Prowler releases. */
export async function getProwlerImportSettings(
  access: WorkspaceAccess,
  signal?: AbortSignal,
): Promise<ProwlerSettingsReply> {
  const response = await fetch(SETTINGS_PATH, { signal: withRequestTimeout(signal), cache: "no-store" });
  if (!response.ok) throw await readError(response);
  const raw = asRecord(await response.json(), "settingsResponse");
  const decodedAccess = decodeWorkspaceAccess(raw.access);
  assertSameScope(decodedAccess, access);
  return {
    access: decodedAccess as ProwlerSettingsReply["access"],
    settings: decodeImportSettings(raw.settings, "settingsResponse.settings"),
    documentStorageAvailable: asBoolean(raw.documentStorageAvailable, "settingsResponse.documentStorageAvailable"),
    supportedVersionRange: asString(raw.supportedVersionRange, "settingsResponse.supportedVersionRange"),
    supportedReleases: decodeSupportedReleases(raw.supportedReleases, "settingsResponse.supportedReleases"),
  };
}

/** Updates workspace Prowler import settings and expected scope (`PUT /api/prowler-imports/settings`). */
export async function updateProwlerImportSettings(
  access: WorkspaceAccess,
  input: UpdateProwlerImportSettingsRequest,
  signal?: AbortSignal,
): Promise<ProwlerSettingsReply> {
  const response = await fetch(SETTINGS_PATH, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await readError(response);
  const raw = asRecord(await response.json(), "updateSettingsResponse");
  const decodedAccess = decodeWorkspaceAccess(raw.access);
  assertSameScope(decodedAccess, access);
  return {
    access: decodedAccess as ProwlerSettingsReply["access"],
    settings: decodeImportSettings(raw.settings, "updateSettingsResponse.settings"),
    documentStorageAvailable: asBoolean(raw.documentStorageAvailable, "updateSettingsResponse.documentStorageAvailable"),
    supportedVersionRange: asString(raw.supportedVersionRange, "updateSettingsResponse.supportedVersionRange"),
    supportedReleases: decodeSupportedReleases(raw.supportedReleases, "updateSettingsResponse.supportedReleases"),
  };
}

/** Reads the verified Prowler AWS check catalog and services (`GET /api/prowler-imports/catalog`). */
export async function listProwlerImportCatalog(
  access: WorkspaceAccess,
  signal?: AbortSignal,
): Promise<ProwlerCatalogReply> {
  const response = await fetch(CATALOG_PATH, { signal: withRequestTimeout(signal), cache: "no-store" });
  if (!response.ok) throw await readError(response);
  const raw = asRecord(await response.json(), "catalogResponse");
  const decodedAccess = decodeWorkspaceAccess(raw.access);
  assertSameScope(decodedAccess, access);
  if (!Array.isArray(raw.checks)) failDecode("catalogResponse.checks");
  return {
    access: decodedAccess as ProwlerCatalogReply["access"],
    version: asString(raw.version, "catalogResponse.version"),
    supportedVersionRange: asString(raw.supportedVersionRange, "catalogResponse.supportedVersionRange"),
    supportedReleases: decodeSupportedReleases(raw.supportedReleases, "catalogResponse.supportedReleases"),
    checks: raw.checks.map((entry, index) => decodeCatalogCheck(entry, `catalogResponse.checks[${index}]`)),
    services: asStringArray(raw.services, "catalogResponse.services"),
  };
}

/** Uploads exact raw Prowler AWS JSON-OCSF bytes (`POST /api/prowler-imports`). */
export async function importProwlerScan(
  access: WorkspaceAccess,
  file: File,
  signal?: AbortSignal,
): Promise<ProwlerScanImportResponse> {
  const bytes = await file.arrayBuffer();
  const params = new URLSearchParams();
  const trimmedName = file.name.trim();
  if (trimmedName) params.set("fileName", trimmedName);
  const query = params.toString();
  const url = query ? `${IMPORTS_PATH}?${query}` : IMPORTS_PATH;
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: bytes,
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await readError(response);
  const raw = asRecord(await response.json(), "importScanResponse");
  const decodedAccess = decodeWorkspaceAccess(raw.access);
  assertSameScope(decodedAccess, access);
  if (!Array.isArray(raw.scopeAssessments)) failDecode("importScanResponse.scopeAssessments");
  return {
    access: decodedAccess as ProwlerScanImportResponse["access"],
    deduplicated: asBoolean(raw.deduplicated, "importScanResponse.deduplicated"),
    import: decodeProwlerScanSummary(raw.import, "importScanResponse.import"),
    scopeAssessments: raw.scopeAssessments.map((entry, index) =>
      decodeScopeAssessment(entry, `importScanResponse.scopeAssessments[${index}]`),
    ),
    frameworkSuggestions: decodeSuggestionCounts(raw.frameworkSuggestions, "importScanResponse.frameworkSuggestions"),
  };
}

/** Formats a byte size cleanly for human-readable file and limit display. */
export function formatByteSize(bytes: number): string {
  const unit = bytes >= 1024 * 1024 ? 1024 * 1024 : bytes >= 1024 ? 1024 : 1;
  const size = bytes / unit;
  const digits = Number.isInteger(size) ? 0 : 1;
  const value = formatNumber(size, {
    useGrouping: false,
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
  if (unit === 1) return translate("prowler.bytes", { value });
  return unit === 1024 ? translate("prowler.kib", { value }) : translate("prowler.mib", { value });
}

/** Formats the API's supported Prowler version range for display (e.g. `5.51.0 to 5.54.0`). */
export function formatVersionRange(
  supportedRange: string,
  releases?: readonly ProwlerSupportedRelease[],
): string {
  if (releases && releases.length > 0) {
    const first = releases[0]?.version;
    const last = releases[releases.length - 1]?.version;
    if (first && last && first !== last) return translate("prowler.range", { first, last });
    if (first) return first;
  }
  const [first, last] = supportedRange.split("..=");
  return first && last ? translate("prowler.range", { first, last }) : supportedRange;
}

/** Plain, distinct refusal message for every API error returned by Prowler import and settings routes. */
export function prowlerRegisterErrorMessage(failure: unknown, fallback: string): string {
  if (!(failure instanceof ProwlerRegisterApiError)) {
    if (failure instanceof ApiError) {
      if (failure.status === 401) return translate("prowler.errors.expired");
      if (failure.status === 403) return translate("prowler.errors.denied");
      if (failure.status === 404) return translate("prowler.errors.missing");
      if (failure.status === 409) return translate("prowler.errors.conflict");
    }
    return fallback;
  }

  const refused = fileScanRefusal(failure);
  if (refused) return refused;
  const body = failure.body;
  switch (failure.code) {
    case "prowler_report_too_large": {
      const limit = formatByteSize(typeof body?.maxBytes === "number" ? body.maxBytes : EVIDENCE_OBJECT_MAX_BYTES);
      return translate("prowler.errors.tooLarge", { limit });
    }
    case "prowler_report_truncated":
      return translate("prowler.errors.truncated");
    case "prowler_report_malformed":
      return translate("prowler.errors.malformed");
    case "prowler_report_empty":
      return translate("prowler.errors.empty");
    case "prowler_schema_mismatch":
      return body?.detail
        ? translate("prowler.errors.schemaDetail", { detail: body.detail })
        : translate("prowler.errors.schema");
    case "unsupported_media_type":
      return translate("prowler.errors.chooseJson");
    case "unsupported_prowler_version": {
      const found = body?.reportVersion ? translate("prowler.version", { version: body.reportVersion }) : translate("prowler.errors.version");
      const supported = body?.supportedVersions?.length
        ? body.supportedVersions.join(", ")
        : body?.supportedRange
          ? formatVersionRange(body.supportedRange)
          : formatVersionRange("5.51.0..=5.54.0");
      return translate("prowler.errors.unsupported", { found, supported });
    }
    case "unsupported_prowler_provider": {
      return body?.reportProvider
        ? translate("prowler.errors.providerDetail", { provider: body.reportProvider })
        : translate("prowler.errors.provider");
    }
    case "prowler_account_mismatch": {
      if (body?.reportAccountId && body?.expectedAccountId) {
        return translate("prowler.errors.accountDetail", {
          actual: body.reportAccountId,
          expected: body.expectedAccountId,
        });
      }
      return translate("prowler.errors.account");
    }
    case "prowler_observation_in_future":
      return translate("prowler.errors.future");
    case "prowler_account_not_configured":
      return translate("prowler.errors.setAccount");
    case "prowler_account_locked":
      return translate("prowler.errors.locked");
    case "prowler_account_managed_by_aws_connector":
      return translate("prowler.errors.managed");
    case "prowler_storage_unavailable":
      return translate("prowler.errors.storage");
    case "prowler_check_record_failed":
      return translate("prowler.errors.record");
    case "prowler_count_overflow":
      return translate("prowler.errors.overflow");
    case "invalid_request":
      return translate("prowler.errors.invalid");
    default:
      break;
  }

  if (failure.status === 401) return translate("prowler.errors.expired");
  if (failure.status === 403) return translate("prowler.errors.denied");
  if (failure.status === 404) return translate("prowler.errors.missing");
  if (failure.status === 409) return translate("prowler.errors.conflict");
  if (failure.status === 413) return translate("prowler.errors.fileSize");
  if (failure.status === 415) return translate("prowler.errors.fileType");
  if (failure.status === 503 && !isServerBusyError(failure)) return translate("prowler.errors.noStorage");
  return fallback;
}
