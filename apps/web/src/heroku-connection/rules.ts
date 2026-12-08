import { ApiError } from "../api";
import { ControlApiError } from "../controls/transport";
import type { HerokuParameters, HerokuPlan, HerokuRunFailure } from "./transport";

export type HerokuTestSpec = {
  readonly ruleId: string;
  readonly title: string;
};

/** All 28 shipped read-only Heroku compliance tests, in catalog order. */
export const HEROKU_TESTS: readonly HerokuTestSpec[] = [
  { ruleId: "heroku-admins-mfa-or-sso", title: "Every Heroku Team admin and Enterprise Account manager uses MFA or SSO" },
  { ruleId: "heroku-all-members-mfa-or-sso", title: "Every Heroku Team and Enterprise Account member uses MFA or SSO" },
  { ruleId: "heroku-leavers-removed", title: "People who left are removed from Heroku teams, enterprise accounts, apps, and invitations" },
  { ruleId: "heroku-admin-count-bounded", title: "Heroku Team admins and Enterprise Account managers stay within operator bounds" },
  { ruleId: "heroku-team-default-role-least-privilege", title: "Heroku Teams do not assign the admin role by default" },
  { ruleId: "heroku-app-collaborators-authorized", title: "External app collaborators on Heroku apps are explicitly approved" },
  { ruleId: "heroku-sso-configured", title: "SAML 2.0 Single Sign-On is configured for Heroku Teams or the Enterprise Account" },
  { ruleId: "heroku-members-sso-federated", title: "Non-exempt members of SSO-enabled Heroku Teams and Enterprise Accounts use SSO" },
  { ruleId: "heroku-enterprise-audit-trail-active", title: "Heroku Enterprise Audit Trail is active and recording events and monthly archives" },
  { ruleId: "heroku-enterprise-audit-archives-retained", title: "Heroku Enterprise Audit Trail monthly archives exist across the required retention period" },
  { ruleId: "heroku-enterprise-email-domains-restricted", title: "Heroku Enterprise Account restricts member email domains to organisation-owned domains" },
  { ruleId: "heroku-team-apps-locked", title: "Production Heroku Team apps are locked to require explicit per-app permissions" },
  { ruleId: "heroku-stale-team-invitations", title: "No pending Heroku Team invitation remains open past the allowed age" },
  { ruleId: "heroku-connector-account-oauth-tokens-scoped-and-rotated", title: "Heroku connector account's own OAuth authorizations are least-privilege and rotated" },
  { ruleId: "heroku-connector-account-no-stale-ssh-keys", title: "Heroku connector account holds no unapproved or stale SSH keys" },
  { ruleId: "heroku-private-space-inbound-ruleset-restricted", title: "Private Spaces do not allow unrestricted inbound traffic from the entire internet" },
  { ruleId: "heroku-production-apps-in-private-space", title: "Production apps run in isolated Private Spaces rather than the Common Runtime" },
  { ruleId: "heroku-internal-apps-use-internal-routing", title: "Designated internal apps in Cedar Private Spaces use Internal Routing" },
  { ruleId: "heroku-private-space-data-addons-isolated", title: "Data add-ons on Private Space apps use Private-tier or Shield-tier isolated plans" },
  { ruleId: "heroku-custom-domains-tls-active", title: "Every custom domain on in-scope Heroku apps has active TLS coverage" },
  { ruleId: "heroku-sni-certificates-valid-and-not-expiring", title: "All SNI TLS certificates are CA-signed, not self-signed, and not expiring soon" },
  { ruleId: "heroku-private-space-tls-cipher-suite-modern", title: "Cedar Private Space apps enable the modern TLS cipher suite feature (spaces-tls-modern)" },
  { ruleId: "heroku-postgres-production-tier-rollback-capable", title: "Production Heroku Postgres databases run on Standard tier or higher for Rollback" },
  { ruleId: "heroku-postgres-high-availability-tier", title: "Production Heroku Postgres databases run on an HA-eligible Classic plan tier" },
  { ruleId: "heroku-kvs-persistence-and-ha-tier", title: "Production Heroku Key-Value Store instances use persistent, High Availability plans" },
  { ruleId: "heroku-apps-supported-stack", title: "Active Heroku apps run on a supported, non-deprecated operating system stack" },
  { ruleId: "heroku-apps-log-drains-configured-and-encrypted", title: "Production Heroku apps forward logs over encrypted, certificate-verified drains" },
  { ruleId: "heroku-team-addon-controls-enforced", title: "Heroku Team Add-on Controls allowlisting is enabled and active add-ons match" },
];

export const HEROKU_TEST_TITLES: ReadonlyMap<string, string> = new Map(
  HEROKU_TESTS.map((spec) => [spec.ruleId, spec.title]),
);

export const PLAN_LABELS: Record<HerokuPlan, string> = {
  personal: "Personal",
  teams: "Teams",
  enterprise: "Enterprise",
  unknown: "Not detected",
};

export type SelectableHerokuPlan = Exclude<HerokuPlan, "unknown">;

export const SELECTABLE_PLAN_OPTIONS: { value: SelectableHerokuPlan; label: string }[] = [
  { value: "personal", label: "Personal" },
  { value: "teams", label: "Teams" },
  { value: "enterprise", label: "Enterprise" },
];

export function isSelectablePlan(value: string | null): value is SelectableHerokuPlan {
  return value === "personal" || value === "teams" || value === "enterprise";
}

export type NoticeMessage = { title: string; description: string };

/** Why a collection run stopped before reading Heroku, without exposing raw API error codes. */
export const RUN_FAILURE_MESSAGES: Record<HerokuRunFailure, NoticeMessage> = {
  token_unreadable: {
    title: "The Heroku OAuth token could not be read",
    description: "Nothing was read. Check the server token file and encryption key, reconnect Heroku, then run again.",
  },
  token_refused: {
    title: "Heroku refused the OAuth token",
    description: "Nothing was read. The token may have been revoked or expired: update the server token file and reconnect Heroku.",
  },
  no_scope: {
    title: "The Heroku token lacks required read-only scopes",
    description: "Nothing was read. Mint a Heroku OAuth token with the identity and read scopes, update the server token file, and reconnect.",
  },
  unavailable: {
    title: "Heroku could not be reached",
    description: "Nothing was read. Check outbound HTTPS access to Heroku, then run again.",
  },
};

export function isAccessFailure(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

function errorCodeOf(error: unknown): string | undefined {
  return error instanceof ControlApiError ? error.code : undefined;
}

function statusOf(error: unknown): number | undefined {
  return error instanceof ApiError ? error.status : undefined;
}

export function parameterValidationMessage(code: string | undefined): string | null {
  switch (code) {
    case "invalid_schedule_interval":
      return "Enter a whole number of hours from 1 to 168.";
    case "invalid_min_ipv4_prefix_length":
      return "Minimum IPv4 prefix length must be between 0 and 32.";
    case "invalid_min_archive_months":
      return "Minimum archive retention months is out of range.";
    case "invalid_leaver_grace_days":
      return "Leaver grace days is out of range.";
    case "invalid_max_pending_invitation_days":
      return "Maximum pending invitation days is out of range.";
    case "invalid_max_token_age_days":
      return "Maximum token age days is out of range.";
    case "invalid_max_ssh_key_age_days":
      return "Maximum SSH key age days is out of range.";
    case "invalid_min_cert_days_remaining":
      return "Minimum certificate days remaining is out of range.";
    case "invalid_team_admin_bounds":
      return "Minimum team admins cannot exceed maximum team admins.";
    case "invalid_enterprise_manager_bounds":
      return "Minimum enterprise managers cannot exceed maximum enterprise managers.";
    default:
      return null;
  }
}

export function connectErrorMessage(error: unknown): string {
  const code = errorCodeOf(error);
  const paramError = parameterValidationMessage(code);
  if (paramError) return paramError;
  switch (code) {
    case "heroku_token_unreadable":
      return "The server's Heroku OAuth token file could not be read or held no usable token. Check Setup check and try again.";
    case "heroku_token_refused":
      return "Heroku refused the OAuth token from the server token file. Confirm the token is active and try again.";
    case "heroku_scope_missing":
      return "The Heroku OAuth token is missing the required identity or read scope. Mint a read-only token and try again.";
    case "heroku_unavailable":
      return "Heroku could not be reached. Check outbound HTTPS access to Heroku and try again.";
    case "heroku_seal_unavailable":
      return "The Heroku token could not be sealed on the server. Check the server encryption key and try again.";
    case "collection_paused":
      return "Collection is paused until an administrator confirms this restored installation.";
    default:
      if (statusOf(error) === 404) {
        return "Heroku is not configured for this workspace on the server. Open Setup check to review settings.";
      }
      return "Heroku could not be connected. Try again.";
  }
}

export function verifyFailureNotice(error: unknown): NoticeMessage {
  const code = errorCodeOf(error);
  switch (code) {
    case "connector_disconnected":
      return {
        title: "Heroku is disconnected",
        description: "Connect Heroku to seal a fresh token before verifying the connection.",
      };
    case "collection_paused":
      return {
        title: "Collection is paused",
        description: "An administrator must confirm this restored installation before verifying connections.",
      };
    case "heroku_token_unreadable":
      return {
        title: "The sealed Heroku token could not be opened",
        description: "Reconnect Heroku so the server seals the current token file again.",
      };
    case "heroku_token_refused":
      return {
        title: "Heroku refused the stored OAuth token",
        description: "The token may have been revoked or expired. Update the server token file and reconnect Heroku.",
      };
    case "heroku_scope_missing":
      return {
        title: "The Heroku token is missing a required read-only scope",
        description: "Mint a token with identity and read scopes, update the server token file, and reconnect Heroku.",
      };
    case "heroku_unavailable":
      return {
        title: "Heroku could not be reached",
        description: "Check outbound HTTPS access to Heroku, then verify again.",
      };
    default:
      if (statusOf(error) === 404) {
        return {
          title: "No Heroku connection is saved",
          description: "Connect Heroku first, then verify the connection.",
        };
      }
      return {
        title: "The Heroku connection could not be verified",
        description: "Try again. Open Setup check to inspect server settings.",
      };
  }
}

export function runErrorMessage(error: unknown): { message: string; retryable: boolean; shouldRefresh: boolean } {
  const code = errorCodeOf(error);
  switch (code) {
    case "heroku_run_in_progress":
      return { message: "A Heroku run is already in progress.", retryable: false, shouldRefresh: true };
    case "connector_disconnected":
      return { message: "Heroku is disconnected.", retryable: false, shouldRefresh: true };
    case "collection_paused":
      return {
        message: "Collection is paused until an administrator confirms this restored installation.",
        retryable: false,
        shouldRefresh: true,
      };
    case "heroku_connection_changed":
      return { message: "The Heroku connection changed during the run. Try running again.", retryable: true, shouldRefresh: true };
    case "heroku_run_superseded":
      return { message: "Another Heroku run finished first.", retryable: false, shouldRefresh: true };
    default:
      if (statusOf(error) === 404) {
        return { message: "No Heroku connection is saved.", retryable: false, shouldRefresh: true };
      }
      return { message: "The Heroku tests could not run.", retryable: true, shouldRefresh: false };
  }
}

export function scheduleErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  const code = errorCodeOf(error);
  const paramError = parameterValidationMessage(code);
  if (paramError) return { message: paramError, shouldRefresh: false };
  if (code === "connector_disconnected") {
    return { message: "Heroku is disconnected. Connect Heroku before enabling scheduled runs.", shouldRefresh: true };
  }
  if (statusOf(error) === 404) {
    return { message: "No Heroku connection is saved.", shouldRefresh: true };
  }
  return { message: "The Heroku schedule could not be saved. Try again.", shouldRefresh: false };
}

export function parametersErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  const code = errorCodeOf(error);
  const paramError = parameterValidationMessage(code);
  if (paramError) return { message: paramError, shouldRefresh: false };
  if (code === "connector_disconnected") {
    return { message: "Heroku is disconnected. Connect Heroku before updating rule parameters.", shouldRefresh: true };
  }
  if (statusOf(error) === 404) {
    return { message: "No Heroku connection is saved.", shouldRefresh: true };
  }
  return { message: "The Heroku rule parameters could not be saved. Try again.", shouldRefresh: false };
}

export function disconnectErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  if (statusOf(error) === 404) {
    return { message: "Heroku is already disconnected.", shouldRefresh: true };
  }
  return { message: "Heroku could not be disconnected. Try again.", shouldRefresh: false };
}

export type ParameterSummaryRow = {
  key: string;
  label: string;
  value: string;
};

function formatDays(value: number): string {
  return value === 1 ? "1 day" : `${value} days`;
}

function formatMonths(value: number): string {
  return value === 1 ? "1 month" : `${value} months`;
}

function formatList(values: readonly string[] | null | undefined): string | null {
  if (!values || values.length === 0) return null;
  return values.join(", ");
}

/** Human-readable rows for every non-empty parameter stored on the Heroku connection. */
export function configuredParameterRows(params: HerokuParameters): ParameterSummaryRow[] {
  const rows: ParameterSummaryRow[] = [];
  const addList = (key: string, label: string, values: readonly string[] | null | undefined) => {
    const text = formatList(values);
    if (text !== null) rows.push({ key, label, value: text });
  };
  const addNumber = (key: string, label: string, value: number | null | undefined, format: (n: number) => string = String) => {
    if (value !== null && value !== undefined) rows.push({ key, label, value: format(value) });
  };
  const addBool = (key: string, label: string, value: boolean | null | undefined) => {
    if (value !== null && value !== undefined) rows.push({ key, label, value: value ? "Required" : "Not required" });
  };

  addList("productionApps", "Production apps", params.productionApps);
  addList("internalApps", "Internal apps", params.internalApps);
  addList("allowedEmailDomains", "Allowed email domains", params.allowedEmailDomains);
  addList("approvedCollaboratorEmails", "Approved collaborator emails", params.approvedCollaboratorEmails);
  addList("allowedCollaboratorDomains", "Allowed collaborator domains", params.allowedCollaboratorDomains);
  addList("approvedNonFederatedAccounts", "Approved non-federated accounts", params.approvedNonFederatedAccounts);
  addList("approvedExternalMembers", "Approved external members", params.approvedExternalMembers);
  addList("allowedDefaultRoles", "Allowed default team roles", params.allowedDefaultRoles);
  addList("approvedKeyFingerprints", "Approved SSH key fingerprints", params.approvedKeyFingerprints);
  addList("publicFacingSpaces", "Public-facing Private Spaces", params.publicFacingSpaces);
  addList("exemptAddons", "Exempt data add-ons", params.exemptAddons);
  addList("ephemeralCacheAddons", "Ephemeral cache add-ons", params.ephemeralCacheAddons);
  addList("externalTlsDomains", "External TLS domains", params.externalTlsDomains);

  addNumber("leaverGraceDays", "Leaver grace window", params.leaverGraceDays, formatDays);
  addNumber("minTeamAdmins", "Minimum team admins", params.minTeamAdmins);
  addNumber("maxTeamAdmins", "Maximum team admins", params.maxTeamAdmins);
  addNumber("minEnterpriseManagers", "Minimum enterprise managers", params.minEnterpriseManagers);
  addNumber("maxEnterpriseManagers", "Maximum enterprise managers", params.maxEnterpriseManagers);
  addNumber("maxPendingInvitationDays", "Maximum pending invitation age", params.maxPendingInvitationDays, formatDays);
  addNumber("maxTokenAgeDays", "Maximum OAuth token age", params.maxTokenAgeDays, formatDays);
  addNumber("maxSshKeyAgeDays", "Maximum SSH key age", params.maxSshKeyAgeDays, formatDays);
  addNumber("minArchiveMonths", "Minimum Audit Trail archive retention", params.minArchiveMonths, formatMonths);
  addNumber("minCertDaysRemaining", "Minimum SNI certificate days remaining", params.minCertDaysRemaining, formatDays);
  addNumber("minIpv4PrefixLength", "Minimum IPv4 CIDR prefix length", params.minIpv4PrefixLength, (n) => `/${n}`);

  addBool("requireTokenExpiry", "Require OAuth token expiry", params.requireTokenExpiry);
  addBool("requireShieldSpace", "Require Shield Private Space", params.requireShieldSpace);
  addBool("requireShieldDataPlans", "Require Shield data plans", params.requireShieldDataPlans);
  addBool("requireProductionHa", "Require production Postgres HA", params.requireProductionHa);
  addBool("failOnDeprecatedStack", "Fail on deprecated stacks", params.failOnDeprecatedStack);
  addBool("failOnAllowlistExceptions", "Fail on add-on allowlist exceptions", params.failOnAllowlistExceptions);

  return rows;
}

export type ParameterDraft = {
  productionApps: string;
  allowedEmailDomains: string;
  leaverGraceDays: string;
  minTeamAdmins: string;
  maxTeamAdmins: string;
  minEnterpriseManagers: string;
  maxEnterpriseManagers: string;
  maxPendingInvitationDays: string;
  maxTokenAgeDays: string;
  minArchiveMonths: string;
  minCertDaysRemaining: string;
  minIpv4PrefixLength: string;
  requireTokenExpiry: boolean;
  requireShieldSpace: boolean;
  requireProductionHa: boolean;
  failOnDeprecatedStack: boolean;
  failOnAllowlistExceptions: boolean;
};

function joinList(values: readonly string[] | null | undefined): string {
  return values ? values.join(", ") : "";
}

function numString(value: number | null | undefined): string {
  return value === null || value === undefined ? "" : String(value);
}

export function parameterDraftFrom(params: HerokuParameters): ParameterDraft {
  return {
    productionApps: joinList(params.productionApps),
    allowedEmailDomains: joinList(params.allowedEmailDomains),
    leaverGraceDays: numString(params.leaverGraceDays),
    minTeamAdmins: numString(params.minTeamAdmins),
    maxTeamAdmins: numString(params.maxTeamAdmins),
    minEnterpriseManagers: numString(params.minEnterpriseManagers),
    maxEnterpriseManagers: numString(params.maxEnterpriseManagers),
    maxPendingInvitationDays: numString(params.maxPendingInvitationDays),
    maxTokenAgeDays: numString(params.maxTokenAgeDays),
    minArchiveMonths: numString(params.minArchiveMonths),
    minCertDaysRemaining: numString(params.minCertDaysRemaining),
    minIpv4PrefixLength: numString(params.minIpv4PrefixLength),
    requireTokenExpiry: params.requireTokenExpiry === true,
    requireShieldSpace: params.requireShieldSpace === true,
    requireProductionHa: params.requireProductionHa === true,
    failOnDeprecatedStack: params.failOnDeprecatedStack === true,
    failOnAllowlistExceptions: params.failOnAllowlistExceptions === true,
  };
}

function parseOptionalInt(raw: string): { ok: true; value: number | null } | { ok: false } {
  const trimmed = raw.trim();
  if (trimmed === "") return { ok: true, value: null };
  if (!/^[0-9]+$/.test(trimmed)) return { ok: false };
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) return { ok: false };
  return { ok: true, value: parsed };
}

function parseOptionalList(raw: string): string[] | null {
  const items = raw
    .split(/[\n,]/)
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  return items.length === 0 ? null : [...new Set(items)];
}

export type ParameterField = keyof ParameterDraft;
export type ParameterValidationError = { field: ParameterField; message: string };

export function validateParameterDraft(draft: ParameterDraft): ParameterValidationError | null {
  const intFields: readonly [ParameterField, string][] = [
    ["leaverGraceDays", "Leaver grace days"],
    ["minTeamAdmins", "Minimum team admins"],
    ["maxTeamAdmins", "Maximum team admins"],
    ["minEnterpriseManagers", "Minimum enterprise managers"],
    ["maxEnterpriseManagers", "Maximum enterprise managers"],
    ["maxPendingInvitationDays", "Maximum pending invitation days"],
    ["maxTokenAgeDays", "Maximum token age days"],
    ["minArchiveMonths", "Minimum archive retention months"],
    ["minCertDaysRemaining", "Minimum certificate days remaining"],
    ["minIpv4PrefixLength", "Minimum IPv4 prefix length"],
  ];
  const parsed: Partial<Record<ParameterField, number | null>> = {};
  for (const [field, label] of intFields) {
    const result = parseOptionalInt(draft[field] as string);
    if (!result.ok) {
      return { field, message: `${label} must be a whole number of 0 or more.` };
    }
    parsed[field] = result.value;
  }
  const prefix = parsed.minIpv4PrefixLength;
  if (prefix !== null && prefix !== undefined && prefix > 32) {
    return { field: "minIpv4PrefixLength", message: "Minimum IPv4 prefix length must be between 0 and 32." };
  }
  const minTeam = parsed.minTeamAdmins;
  const maxTeam = parsed.maxTeamAdmins;
  if (minTeam !== null && minTeam !== undefined && maxTeam !== null && maxTeam !== undefined && minTeam > maxTeam) {
    return { field: "maxTeamAdmins", message: "Maximum team admins must be at least the minimum." };
  }
  const minEnt = parsed.minEnterpriseManagers;
  const maxEnt = parsed.maxEnterpriseManagers;
  if (minEnt !== null && minEnt !== undefined && maxEnt !== null && maxEnt !== undefined && minEnt > maxEnt) {
    return { field: "maxEnterpriseManagers", message: "Maximum enterprise managers must be at least the minimum." };
  }
  return null;
}

const BOOLEAN_DRAFT_FIELDS = [
  "requireTokenExpiry",
  "requireShieldSpace",
  "requireProductionHa",
  "failOnDeprecatedStack",
  "failOnAllowlistExceptions",
] as const;

type BooleanParameterField = (typeof BOOLEAN_DRAFT_FIELDS)[number];

const BOOLEAN_DRAFT_FIELD_SET: ReadonlySet<ParameterField> = new Set(BOOLEAN_DRAFT_FIELDS);

/** True when any edited field in `draft` would change the parameters captured when the drawer opened. */
export function isParameterDraftDirty(
  openedParams: HerokuParameters,
  openedDraft: ParameterDraft,
  draft: ParameterDraft,
  touched: ReadonlySet<ParameterField>,
): boolean {
  for (const key of BOOLEAN_DRAFT_FIELDS) {
    if (touched.has(key) && (draft[key] ? true : null) !== (openedParams[key] ?? null)) {
      return true;
    }
  }
  for (const key of Object.keys(openedDraft) as ParameterField[]) {
    if (!BOOLEAN_DRAFT_FIELD_SET.has(key) && draft[key] !== openedDraft[key]) {
      return true;
    }
  }
  return false;
}

/**
 * Merges only touched drawer fields back onto `base`, preserving parameters not shown in this form
 * and leaving untouched fields unchanged (so an explicit `false` set through the API survives a save).
 * For touched checkboxes, checked sends `true` and unchecked sends `null` (never `false`);
 * `undefined` is treated as unset (`null`).
 */
export function applyParameterDraft(
  base: HerokuParameters,
  draft: ParameterDraft,
  touched: ReadonlySet<ParameterField>,
): HerokuParameters {
  const listVal = (field: "productionApps" | "allowedEmailDomains"): string[] | null =>
    touched.has(field) ? parseOptionalList(draft[field]) : (base[field] ?? null);
  const intVal = (
    field:
      | "leaverGraceDays"
      | "minTeamAdmins"
      | "maxTeamAdmins"
      | "minEnterpriseManagers"
      | "maxEnterpriseManagers"
      | "maxPendingInvitationDays"
      | "maxTokenAgeDays"
      | "minArchiveMonths"
      | "minCertDaysRemaining"
      | "minIpv4PrefixLength",
  ): number | null => {
    if (!touched.has(field)) return base[field] ?? null;
    const result = parseOptionalInt(draft[field]);
    return result.ok ? result.value : null;
  };
  const boolVal = (field: BooleanParameterField): boolean | null => {
    if (!touched.has(field)) return base[field] ?? null;
    return draft[field] ? true : null;
  };
  return {
    ...base,
    productionApps: listVal("productionApps"),
    allowedEmailDomains: listVal("allowedEmailDomains"),
    leaverGraceDays: intVal("leaverGraceDays"),
    minTeamAdmins: intVal("minTeamAdmins"),
    maxTeamAdmins: intVal("maxTeamAdmins"),
    minEnterpriseManagers: intVal("minEnterpriseManagers"),
    maxEnterpriseManagers: intVal("maxEnterpriseManagers"),
    maxPendingInvitationDays: intVal("maxPendingInvitationDays"),
    maxTokenAgeDays: intVal("maxTokenAgeDays"),
    minArchiveMonths: intVal("minArchiveMonths"),
    minCertDaysRemaining: intVal("minCertDaysRemaining"),
    minIpv4PrefixLength: intVal("minIpv4PrefixLength"),
    requireTokenExpiry: boolVal("requireTokenExpiry"),
    requireShieldSpace: boolVal("requireShieldSpace"),
    requireProductionHa: boolVal("requireProductionHa"),
    failOnDeprecatedStack: boolVal("failOnDeprecatedStack"),
    failOnAllowlistExceptions: boolVal("failOnAllowlistExceptions"),
  };
}
