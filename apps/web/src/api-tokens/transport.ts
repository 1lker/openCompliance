import { translate } from "../i18n/activity-tokens";
import { i18n } from "../i18n";
import type { WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { isNonBlankString, isRecord, isTimestamp } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";

export type ApiTokenRow = components["schemas"]["ApiTokenRow"];
export type ApiTokenScope = components["schemas"]["ApiTokenScope"];
export type ApiTokenControl = components["schemas"]["ApiTokenControl"];
export type ApiTokenEvidenceRequest = components["schemas"]["ApiTokenEvidenceRequest"];
export type ExpiryChoice = components["schemas"]["ApiTokenExpiryChoice"];
type CreateApiTokenBody = components["schemas"]["CreateApiToken"];

export type ApiTokenRegister = {
  tokens: ApiTokenRow[];
  nextAfter: string | null;
  expiry: ExpiryChoice;
  requestsPerMinute: number;
};
export type NewApiToken = Omit<CreateApiTokenBody, "requestId">;
/** A created token and, once, its value: null when a repeated request finds the token already used. */
export type CreatedApiToken = { token: ApiTokenRow; value: string | null };

/** What each scope lets a token do, least first, as the API lists them. A description says only what the label does not. */
export const apiTokenScopes: Record<ApiTokenScope, { label: string; description?: string }> = {
  rotate_token: {
    get label() { return translate("rotateToken"); },
    get description() { return translate("rotateHint"); },
  },
  scim: {
    get label() { return i18n.t("settings.sections.scim"); },
    get description() { return i18n.t("scim:scope"); },
  },
  read_status: {
    get label() { return translate("readStatus"); },
    get description() { return translate("readStatusHint"); },
  },
  push_results: {
    get label() { return translate("pushResults"); },
    get description() { return translate("pushResultsHint"); },
  },
  push_records: {
    get label() { return translate("pushRecords"); },
    get description() { return translate("pushRecordsHint"); },
  },
  upload_evidence: {
    get label() { return translate("uploadEvidence"); },
    get description() { return translate("uploadEvidenceHint"); },
  },
  record_changes: {
    get label() { return translate("recordChanges"); },
    get description() { return translate("recordChangesHint"); },
  },
  read_records: {
    get label() { return i18n.t("automation.read_records.label"); },
    get description() { return i18n.t("automation.read_records.description"); },
  },
  read_code_check_settings: {
    get label() { return translate("readCodeCheckSettings"); },
    get description() { return translate("readCodeCheckSettingsHint"); },
  },
  push_code_check_results: {
    get label() { return translate("pushCodeCheckResults"); },
    get description() { return translate("pushCodeCheckResultsHint"); },
  },
  create_evidence: {
    get label() { return i18n.t("automation.create_evidence.label"); },
    get description() { return i18n.t("automation.create_evidence.description"); },
  },
  run_connector_check: {
    get label() { return i18n.t("automation.run_connector_check.label"); },
    get description() { return i18n.t("automation.run_connector_check.description"); },
  },
  export_audit_handoff: {
    get label() { return i18n.t("automation.export_audit_handoff.label"); },
    get description() { return i18n.t("automation.export_audit_handoff.description"); },
  },
  embed_sign_in: {
    get label() { return translate("embedSignIn"); },
    get description() { return translate("embedSignInHint"); },
  },
  manage_frameworks: {
    get label() { return translate("manageFrameworks"); },
    get description() { return translate("manageFrameworksHint"); },
  },
  write_controls: {
    get label() { return translate("writeControls"); },
  },
  write_risks: {
    get label() { return translate("writeRisks"); },
  },
  write_policies: {
    get label() { return translate("writePolicies"); },
    get description() { return translate("writePoliciesHint"); },
  },
  write_vendors: {
    get label() { return translate("writeVendors"); },
  },
  write_tasks: {
    get label() { return translate("writeTasks"); },
    get description() { return translate("writeTasksHint"); },
  },
  manage_webhooks: {
    get label() { return translate("manageWebhooks"); },
    get description() { return translate("manageWebhooksHint"); },
  },
  ai_assistant: {
    get label() { return translate("aiAssistant"); },
    get description() { return translate("assistantHint"); },
  },
};

const tokensPath = "/api/api-tokens";
const states: ReadonlySet<string> = new Set(["active", "expired", "revoked"]);
export const VALUE = /^oct_[0-9a-f]{16}_[0-9a-f]{64}$/;

function isPerson(value: unknown) {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isTokenId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isUploadControl(value: unknown): value is ApiTokenControl {
  return isRecord(value) && isProgramRecordId(value.id) && isNonBlankString(value.title);
}

function isUploadEvidenceRequest(value: unknown): value is ApiTokenEvidenceRequest {
  return isRecord(value) && isProgramRecordId(value.id) && isProgramRecordId(value.controlId)
    && isNonBlankString(value.controlTitle) && typeof value.prompt === "string";
}

export function isApiTokenRow(value: unknown): value is ApiTokenRow {
  return isRecord(value) && isTokenId(value.id)
    && (value.serviceAccountId == null || isTokenId(value.serviceAccountId)) && typeof value.name === "string" && value.name.trim() !== ""
    && Array.isArray(value.scopes) && value.scopes.every((scope) => typeof scope === "string" && Object.hasOwn(apiTokenScopes, scope))
    && Array.isArray(value.customRules)
    && value.customRules.every((rule) => isRecord(rule) && typeof rule.id === "string" && typeof rule.title === "string")
    && Array.isArray(value.customLists)
    && value.customLists.every((list) => isRecord(list) && isProgramRecordId(list.id) && isNonBlankString(list.name))
    && Array.isArray(value.controls) && value.controls.every(isUploadControl)
    && Array.isArray(value.evidenceRequests) && value.evidenceRequests.every(isUploadEvidenceRequest)
    && typeof value.hint === "string" && /^oct_[0-9a-f]{16}$/.test(value.hint)
    && typeof value.state === "string" && states.has(value.state)
    && isPerson(value.createdBy)
    && (value.responsible === undefined ? value.serviceAccountId == null : value.serviceAccountId != null && isPerson(value.responsible))
    && isTimestamp(value.createdAt) && isTimestamp(value.expiresAt)
    && (value.lastRotatedAt == null || isTimestamp(value.lastRotatedAt))
    && (value.lastUsedAt === null || isTimestamp(value.lastUsedAt))
    && (value.revokedAt === null || isTimestamp(value.revokedAt))
    && (value.revokedBy === null || isPerson(value.revokedBy))
    && (value.replaceAdvised === undefined || value.replaceAdvised === true)
    && (value.state === "revoked") === (value.revokedAt !== null);
}

export function isExpiryChoice(value: unknown): value is ExpiryChoice {
  return isRecord(value) && isControlDate(value.defaultExpiresOn) && isControlDate(value.earliestExpiresOn)
    && isControlDate(value.latestExpiresOn)
    && value.earliestExpiresOn <= value.defaultExpiresOn && value.defaultExpiresOn <= value.latestExpiresOn;
}

export async function listApiTokens(access: WorkspaceAccess, after: string | null, signal: AbortSignal): Promise<ApiTokenRegister> {
  const path = after ? `${tokensPath}?${new URLSearchParams({ after })}` : tokensPath;
  const { tokens, nextAfter, expiry, requestsPerMinute } = await requestControlPayload(path, access, { signal });
  if (!Array.isArray(tokens) || !tokens.every(isApiTokenRow) || (nextAfter !== null && !isTokenId(nextAfter))
    || !isExpiryChoice(expiry) || typeof requestsPerMinute !== "number" || !Number.isSafeInteger(requestsPerMinute)) {
    throw new Error("Invalid API token register");
  }
  return { tokens, nextAfter, expiry, requestsPerMinute };
}

/** One page of what a token that uploads evidence may be limited to, 30 at a time by identifier. */
export type UploadTargetPage<T> = { items: T[]; nextAfter: string | null };

async function listUploadTargets<T>(kind: "controls" | "evidence-requests", key: "controls" | "evidenceRequests",
  isItem: (value: unknown) => value is T, access: WorkspaceAccess, after: string | null,
  signal: AbortSignal, q?: string): Promise<UploadTargetPage<T>> {
  // A picker's read always says what it searches for, blank included, so it is never taken for the list's own read.
  const params = new URLSearchParams({ ...(after ? { after } : {}), ...(q !== undefined ? { q } : {}) }).toString();
  const path = `${tokensPath}/upload-targets/${kind}${params ? `?${params}` : ""}`;
  const payload = await requestControlPayload(path, access, { signal });
  const items = payload[key];
  const { nextAfter } = payload;
  if (!Array.isArray(items) || !items.every(isItem) || (nextAfter !== null && !isProgramRecordId(nextAfter))) {
    throw new Error("Invalid API token upload targets");
  }
  return { items, nextAfter };
}

export function listUploadControls(access: WorkspaceAccess, after: string | null, signal: AbortSignal) {
  return listUploadTargets("controls", "controls", isUploadControl, access, after, signal);
}

export function listUploadEvidenceRequests(access: WorkspaceAccess, after: string | null, signal: AbortSignal) {
  return listUploadTargets("evidence-requests", "evidenceRequests", isUploadEvidenceRequest, access, after, signal);
}

/**
 * One server answer for the upload pickers: with no text the first targets, with text the targets that hold it (a
 * control by its title, a request by its prompt or its control's title). Text longer than the server takes finds none.
 */
async function searchUploadTargets<T>(kind: "controls" | "evidence-requests", key: "controls" | "evidenceRequests",
  isItem: (value: unknown) => value is T, access: WorkspaceAccess, text: string, signal: AbortSignal) {
  const q = text.trim();
  if ([...q].length > TITLE_MAX) return { items: [] as T[], hasMore: false };
  const { items, nextAfter } = await listUploadTargets(kind, key, isItem, access, null, signal, q);
  return { items, hasMore: nextAfter !== null };
}

export function searchUploadControls(access: WorkspaceAccess, text: string, signal: AbortSignal) {
  return searchUploadTargets("controls", "controls", isUploadControl, access, text, signal);
}

export function searchUploadEvidenceRequests(access: WorkspaceAccess, text: string, signal: AbortSignal) {
  return searchUploadTargets("evidence-requests", "evidenceRequests", isUploadEvidenceRequest, access, text, signal);
}

function post(access: WorkspaceAccess, path: string, body: object, signal: AbortSignal) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
}

export async function createApiToken(access: WorkspaceAccess, input: NewApiToken, requestId: string,
  signal: AbortSignal): Promise<CreatedApiToken> {
  const body: CreateApiTokenBody = { ...input, requestId };
  const { token, value } = await post(access, tokensPath, body, signal);
  if (!isApiTokenRow(token) || (value !== null && (typeof value !== "string" || !VALUE.test(value)
    || !value.startsWith(token.hint)))) {
    throw new Error("Invalid created API token");
  }
  return { token, value };
}

export type GrantTarget = components["schemas"]["RevokeServiceGrant"];

export async function revokeServiceAccess(access: WorkspaceAccess, account: string, grant: GrantTarget | undefined,
  signal: AbortSignal): Promise<ApiTokenRow> {
  const path = `/api/service-accounts/${encodeURIComponent(account)}/${grant ? "grants/" : ""}revoke`;
  const { token } = await post(access, path, grant ?? {}, signal);
  if (!isApiTokenRow(token) || token.serviceAccountId !== account || (!grant && token.state !== "revoked")) {
    throw new Error("Invalid service account response");
  }
  return token;
}

/** Hands a service account to another internal member, who answers for it from now on. */
export async function reassignServiceAccount(access: WorkspaceAccess, account: string, memberId: string,
  signal: AbortSignal): Promise<ApiTokenRow> {
  const body: components["schemas"]["ReassignServiceAccount"] = { memberId };
  const { token } = await post(access, `/api/service-accounts/${encodeURIComponent(account)}/responsible`, body, signal);
  if (!isApiTokenRow(token) || token.serviceAccountId !== account || token.responsible?.id !== memberId) {
    throw new Error("Invalid service account response");
  }
  return token;
}

export async function revokeApiToken(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<ApiTokenRow> {
  const { token } = await post(access, `${tokensPath}/${encodeURIComponent(id)}/revoke`, {}, signal);
  if (!isApiTokenRow(token) || token.id !== id || token.state !== "revoked") throw new Error("Invalid revoked API token");
  return token;
}
