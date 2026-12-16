import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import type { HerokuParameters, HerokuPlan, HerokuRunFailure } from "./transport";

export type HerokuTestSpec = {
  readonly ruleId: string;
  readonly title: string;
};

/** All 28 shipped read-only Heroku compliance tests, in catalog order. */
export const HEROKU_TESTS: readonly HerokuTestSpec[] = [
  { ruleId: "heroku-admins-mfa-or-sso", get title() { return connectorText("providers.heroku.everyHerokuTeamAdminAndEnterpriseAccountManager"); } },
  { ruleId: "heroku-all-members-mfa-or-sso", get title() { return connectorText("providers.heroku.everyHerokuTeamAndEnterpriseAccountMemberUses"); } },
  { ruleId: "heroku-leavers-removed", get title() { return connectorText("providers.heroku.peopleWhoLeftAreRemovedFromHerokuTeams"); } },
  { ruleId: "heroku-admin-count-bounded", get title() { return connectorText("providers.heroku.herokuTeamAdminsAndEnterpriseAccountManagersStay"); } },
  { ruleId: "heroku-team-default-role-least-privilege", get title() { return connectorText("providers.heroku.herokuTeamsDoNotAssignTheAdminRole"); } },
  { ruleId: "heroku-app-collaborators-authorized", get title() { return connectorText("providers.heroku.externalAppCollaboratorsOnHerokuAppsAreExplicitly"); } },
  { ruleId: "heroku-sso-configured", get title() { return connectorText("providers.heroku.saml20SingleSignOnIsConfigured"); } },
  { ruleId: "heroku-members-sso-federated", get title() { return connectorText("providers.heroku.nonExemptMembersOfSSOEnabledHerokuTeams"); } },
  { ruleId: "heroku-enterprise-audit-trail-active", get title() { return connectorText("providers.heroku.herokuEnterpriseAuditTrailIsActiveAndRecording"); } },
  { ruleId: "heroku-enterprise-audit-archives-retained", get title() { return connectorText("providers.heroku.herokuEnterpriseAuditTrailMonthlyArchivesExistAcross"); } },
  { ruleId: "heroku-enterprise-email-domains-restricted", get title() { return connectorText("providers.heroku.herokuEnterpriseAccountRestrictsMemberEmailDomainsTo"); } },
  { ruleId: "heroku-team-apps-locked", get title() { return connectorText("providers.heroku.productionHerokuTeamAppsAreLockedToRequire"); } },
  { ruleId: "heroku-stale-team-invitations", get title() { return connectorText("providers.heroku.noPendingHerokuTeamInvitationRemainsOpenPast"); } },
  { ruleId: "heroku-connector-account-oauth-tokens-scoped-and-rotated", get title() { return connectorText("providers.heroku.herokuConnectorAccountSOwnOAuthAuthorizationsAre"); } },
  { ruleId: "heroku-connector-account-no-stale-ssh-keys", get title() { return connectorText("providers.heroku.herokuConnectorAccountHoldsNoUnapprovedOrStale"); } },
  { ruleId: "heroku-private-space-inbound-ruleset-restricted", get title() { return connectorText("providers.heroku.privateSpacesDoNotAllowUnrestrictedInboundTraffic"); } },
  { ruleId: "heroku-production-apps-in-private-space", get title() { return connectorText("providers.heroku.productionAppsRunInIsolatedPrivateSpacesRather"); } },
  { ruleId: "heroku-internal-apps-use-internal-routing", get title() { return connectorText("providers.heroku.designatedInternalAppsInCedarPrivateSpacesUse"); } },
  { ruleId: "heroku-private-space-data-addons-isolated", get title() { return connectorText("providers.heroku.dataAddOnsOnPrivateSpaceAppsUse"); } },
  { ruleId: "heroku-custom-domains-tls-active", get title() { return connectorText("providers.heroku.everyCustomDomainOnInScopeHerokuApps"); } },
  { ruleId: "heroku-sni-certificates-valid-and-not-expiring", get title() { return connectorText("providers.heroku.allSNITLSCertificatesAreCASignedNot"); } },
  { ruleId: "heroku-private-space-tls-cipher-suite-modern", get title() { return connectorText("providers.heroku.cedarPrivateSpaceAppsEnableTheModernTLS"); } },
  { ruleId: "heroku-postgres-production-tier-rollback-capable", get title() { return connectorText("providers.heroku.productionHerokuPostgresDatabasesRunOnStandardTier"); } },
  { ruleId: "heroku-postgres-high-availability-tier", get title() { return connectorText("providers.heroku.productionHerokuPostgresDatabasesRunOnAnHA"); } },
  { ruleId: "heroku-kvs-persistence-and-ha-tier", get title() { return connectorText("providers.heroku.productionHerokuKeyValueStoreInstancesUsePersistent"); } },
  { ruleId: "heroku-apps-supported-stack", get title() { return connectorText("providers.heroku.activeHerokuAppsRunOnASupportedNon"); } },
  { ruleId: "heroku-apps-log-drains-configured-and-encrypted", get title() { return connectorText("providers.heroku.productionHerokuAppsForwardLogsOverEncryptedCertificate"); } },
  { ruleId: "heroku-team-addon-controls-enforced", get title() { return connectorText("providers.heroku.herokuTeamAddOnControlsAllowlistingIsEnabled"); } },
];

export const PLAN_LABELS: Record<HerokuPlan, string> = {
  get personal() { return connectorText("providers.common.personal"); },
  get teams() { return connectorText("providers.common.teams"); },
  get enterprise() { return connectorText("providers.common.enterprise"); },
  get unknown() { return connectorText("providers.heroku.notDetected"); },
};

export type SelectableHerokuPlan = Exclude<HerokuPlan, "unknown">;

export const SELECTABLE_PLAN_OPTIONS: { value: SelectableHerokuPlan; label: string }[] = [
  { value: "personal", get label() { return connectorText("providers.common.personal"); } },
  { value: "teams", get label() { return connectorText("providers.common.teams"); } },
  { value: "enterprise", get label() { return connectorText("providers.common.enterprise"); } },
];

export function isSelectablePlan(value: string | null): value is SelectableHerokuPlan {
  return value === "personal" || value === "teams" || value === "enterprise";
}

export type NoticeMessage = { title: string; description: string };

/** Why a collection run stopped before reading Heroku, without exposing raw API error codes. */
export const RUN_FAILURE_MESSAGES: Record<HerokuRunFailure, NoticeMessage> = {
  token_unreadable: {
    get title() { return connectorText("providers.heroku.theHerokuOAuthTokenCouldNotBeRead"); },
    get description() { return connectorText("providers.heroku.nothingWasReadCheckTheServerTokenFile"); },
  },
  token_refused: {
    get title() { return connectorText("providers.heroku.herokuRefusedTheOAuthToken"); },
    get description() { return connectorText("providers.heroku.nothingWasReadTheTokenMayHaveBeen"); },
  },
  no_scope: {
    get title() { return connectorText("providers.heroku.theHerokuTokenLacksRequiredReadOnlyScopes"); },
    get description() { return connectorText("providers.heroku.nothingWasReadMintAHerokuOAuthToken"); },
  },
  unavailable: {
    get title() { return connectorText("providers.heroku.herokuCouldNotBeReached"); },
    get description() { return connectorText("providers.heroku.nothingWasReadCheckOutboundHTTPSAccessTo"); },
  },
};

export function isAccessFailure(error: unknown): boolean {
  return isAuthError(error);
}

function errorCodeOf(error: unknown): string | undefined {
  return apiErrorCode(error);
}

function statusOf(error: unknown): number | undefined {
  return error instanceof ApiError ? error.status : undefined;
}

export function parameterValidationMessage(code: string | undefined): string | null {
  switch (code) {
    case "invalid_schedule_interval":
      return connectorText("providers.common.enterAWholeNumberOfHoursFrom1");
    case "invalid_min_ipv4_prefix_length":
      return connectorText("providers.heroku.minimumIPv4PrefixLengthMustBeBetween0");
    case "invalid_min_archive_months":
      return connectorText("providers.heroku.minimumArchiveRetentionMonthsIsOutOfRange");
    case "invalid_leaver_grace_days":
      return connectorText("providers.heroku.leaverGraceDaysIsOutOfRange");
    case "invalid_max_pending_invitation_days":
      return connectorText("providers.heroku.maximumPendingInvitationDaysIsOutOfRange");
    case "invalid_max_token_age_days":
      return connectorText("providers.heroku.maximumTokenAgeDaysIsOutOfRange");
    case "invalid_max_ssh_key_age_days":
      return connectorText("providers.heroku.maximumSSHKeyAgeDaysIsOutOf");
    case "invalid_min_cert_days_remaining":
      return connectorText("providers.heroku.minimumCertificateDaysRemainingIsOutOfRange");
    case "invalid_team_admin_bounds":
      return connectorText("providers.heroku.minimumTeamAdminsCannotExceedMaximumTeamAdmins");
    case "invalid_enterprise_manager_bounds":
      return connectorText("providers.heroku.minimumEnterpriseManagersCannotExceedMaximumEnterpriseManagers");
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
      return connectorText("providers.heroku.theServerSHerokuOAuthTokenFileCould");
    case "heroku_token_refused":
      return connectorText("providers.heroku.herokuRefusedTheOAuthTokenFromTheServer");
    case "heroku_scope_missing":
      return connectorText("providers.heroku.theHerokuOAuthTokenIsMissingTheRequired");
    case "heroku_unavailable":
      return connectorText("providers.heroku.herokuCouldNotBeReachedCheckOutboundHTTPS");
    case "heroku_seal_unavailable":
      return connectorText("providers.heroku.theHerokuTokenCouldNotBeSealedOn");
    case "collection_paused":
      return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis");
    default:
      if (statusOf(error) === 404) {
        return connectorText("providers.heroku.herokuIsNotConfiguredForThisWorkspaceOn");
      }
      return connectorText("providers.heroku.herokuCouldNotBeConnectedTryAgain");
  }
}

export function verifyFailureNotice(error: unknown): NoticeMessage {
  const code = errorCodeOf(error);
  switch (code) {
    case "connector_disconnected":
      return {
        title: connectorText("providers.heroku.herokuIsDisconnected"),
        description: connectorText("providers.heroku.connectHerokuToSealAFreshTokenBefore"),
      };
    case "collection_paused":
      return {
        title: connectorText("providers.common.collectionIsPaused"),
        description: connectorText("providers.common.anAdministratorMustConfirmThisRestoredInstallationBefore"),
      };
    case "heroku_token_unreadable":
      return {
        title: connectorText("providers.heroku.theSealedHerokuTokenCouldNotBeOpened"),
        description: connectorText("providers.heroku.reconnectHerokuSoTheServerSealsTheCurrent"),
      };
    case "heroku_token_refused":
      return {
        title: connectorText("providers.heroku.herokuRefusedTheStoredOAuthToken"),
        description: connectorText("providers.heroku.theTokenMayHaveBeenRevokedOrExpired"),
      };
    case "heroku_scope_missing":
      return {
        title: connectorText("providers.heroku.theHerokuTokenIsMissingARequiredRead"),
        description: connectorText("providers.heroku.mintATokenWithIdentityAndReadScopes"),
      };
    case "heroku_unavailable":
      return {
        title: connectorText("providers.heroku.herokuCouldNotBeReached"),
        description: connectorText("providers.heroku.checkOutboundHTTPSAccessToHerokuThenVerify"),
      };
    default:
      if (statusOf(error) === 404) {
        return {
          title: connectorText("providers.heroku.noHerokuConnectionIsSaved"),
          description: connectorText("providers.heroku.connectHerokuFirstThenVerifyTheConnection"),
        };
      }
      return {
        title: connectorText("providers.heroku.theHerokuConnectionCouldNotBeVerified"),
        description: connectorText("providers.heroku.tryAgainOpenWorkspaceSettingsToInspectServer"),
      };
  }
}

export function runErrorMessage(error: unknown): { message: string; retryable: boolean; shouldRefresh: boolean } {
  const code = errorCodeOf(error);
  switch (code) {
    case "heroku_run_in_progress":
      return { message: connectorText("providers.heroku.aHerokuRunIsAlreadyInProgress"), retryable: false, shouldRefresh: true };
    case "connector_disconnected":
      return { message: connectorText("providers.heroku.herokuIsDisconnected2"), retryable: false, shouldRefresh: true };
    case "collection_paused":
      return {
        message: connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis"),
        retryable: false,
        shouldRefresh: true,
      };
    case "heroku_connection_changed":
      return { message: connectorText("providers.heroku.theHerokuConnectionChangedDuringTheRunTry"), retryable: true, shouldRefresh: true };
    case "heroku_run_superseded":
      return { message: connectorText("providers.heroku.anotherHerokuRunFinishedFirst"), retryable: false, shouldRefresh: true };
    default:
      if (statusOf(error) === 404) {
        return { message: connectorText("providers.heroku.noHerokuConnectionIsSaved2"), retryable: false, shouldRefresh: true };
      }
      return { message: connectorText("providers.heroku.theHerokuTestsCouldNotRun"), retryable: true, shouldRefresh: false };
  }
}

export function scheduleErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  const code = errorCodeOf(error);
  const paramError = parameterValidationMessage(code);
  if (paramError) return { message: paramError, shouldRefresh: false };
  if (code === "connector_disconnected") {
    return { message: connectorText("providers.heroku.herokuIsDisconnectedConnectHerokuBeforeEnablingScheduled"), shouldRefresh: true };
  }
  if (statusOf(error) === 404) {
    return { message: connectorText("providers.heroku.noHerokuConnectionIsSaved2"), shouldRefresh: true };
  }
  return { message: connectorText("providers.heroku.theHerokuScheduleCouldNotBeSavedTry"), shouldRefresh: false };
}

export function parametersErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  const code = errorCodeOf(error);
  const paramError = parameterValidationMessage(code);
  if (paramError) return { message: paramError, shouldRefresh: false };
  if (code === "connector_disconnected") {
    return { message: connectorText("providers.heroku.herokuIsDisconnectedConnectHerokuBeforeUpdatingRule"), shouldRefresh: true };
  }
  if (statusOf(error) === 404) {
    return { message: connectorText("providers.heroku.noHerokuConnectionIsSaved2"), shouldRefresh: true };
  }
  return { message: connectorText("providers.heroku.theHerokuRuleParametersCouldNotBeSaved"), shouldRefresh: false };
}

export function disconnectErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  if (statusOf(error) === 404) {
    return { message: connectorText("providers.heroku.herokuIsAlreadyDisconnected"), shouldRefresh: true };
  }
  return { message: connectorText("providers.heroku.herokuCouldNotBeDisconnectedTryAgain"), shouldRefresh: false };
}

export type ParameterSummaryRow = {
  key: string;
  label: string;
  value: string;
};

function formatDays(value: number): string {
  return connectorText("providers.common.days2", { count: value, amount: formatCount(value) });
}

function formatMonths(value: number): string {
  return connectorText("providers.heroku.months", { count: value, amount: formatCount(value) });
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
    if (value !== null && value !== undefined) rows.push({ key, label, value: value ? connectorText("providers.heroku.required") : connectorText("providers.common.notRequired") });
  };

  addList("productionApps", connectorText("providers.heroku.productionApps"), params.productionApps);
  addList("internalApps", connectorText("providers.heroku.internalApps"), params.internalApps);
  addList("allowedEmailDomains", connectorText("providers.heroku.allowedEmailDomains"), params.allowedEmailDomains);
  addList("approvedCollaboratorEmails", connectorText("providers.heroku.approvedCollaboratorEmails"), params.approvedCollaboratorEmails);
  addList("allowedCollaboratorDomains", connectorText("providers.heroku.allowedCollaboratorDomains"), params.allowedCollaboratorDomains);
  addList("approvedNonFederatedAccounts", connectorText("providers.heroku.approvedNonFederatedAccounts"), params.approvedNonFederatedAccounts);
  addList("approvedExternalMembers", connectorText("providers.heroku.approvedExternalMembers"), params.approvedExternalMembers);
  addList("allowedDefaultRoles", connectorText("providers.heroku.allowedDefaultTeamRoles"), params.allowedDefaultRoles);
  addList("approvedKeyFingerprints", connectorText("providers.heroku.approvedSSHKeyFingerprints"), params.approvedKeyFingerprints);
  addList("publicFacingSpaces", connectorText("providers.heroku.publicFacingPrivateSpaces"), params.publicFacingSpaces);
  addList("exemptAddons", connectorText("providers.heroku.exemptDataAddOns"), params.exemptAddons);
  addList("ephemeralCacheAddons", connectorText("providers.heroku.ephemeralCacheAddOns"), params.ephemeralCacheAddons);
  addList("externalTlsDomains", connectorText("providers.heroku.externalTLSDomains"), params.externalTlsDomains);

  addNumber("leaverGraceDays", connectorText("providers.heroku.leaverGraceWindow"), params.leaverGraceDays, formatDays);
  addNumber("minTeamAdmins", connectorText("providers.heroku.minimumTeamAdmins"), params.minTeamAdmins);
  addNumber("maxTeamAdmins", connectorText("providers.heroku.maximumTeamAdmins"), params.maxTeamAdmins);
  addNumber("minEnterpriseManagers", connectorText("providers.heroku.minimumEnterpriseManagers"), params.minEnterpriseManagers);
  addNumber("maxEnterpriseManagers", connectorText("providers.heroku.maximumEnterpriseManagers"), params.maxEnterpriseManagers);
  addNumber("maxPendingInvitationDays", connectorText("providers.heroku.maximumPendingInvitationAge"), params.maxPendingInvitationDays, formatDays);
  addNumber("maxTokenAgeDays", connectorText("providers.heroku.maximumOAuthTokenAge"), params.maxTokenAgeDays, formatDays);
  addNumber("maxSshKeyAgeDays", connectorText("providers.heroku.maximumSSHKeyAge"), params.maxSshKeyAgeDays, formatDays);
  addNumber("minArchiveMonths", connectorText("providers.heroku.minimumAuditTrailArchiveRetention"), params.minArchiveMonths, formatMonths);
  addNumber("minCertDaysRemaining", connectorText("providers.heroku.minimumSNICertificateDaysRemaining"), params.minCertDaysRemaining, formatDays);
  addNumber("minIpv4PrefixLength", connectorText("providers.heroku.minimumIPv4CIDRPrefixLength"), params.minIpv4PrefixLength, (n) => `/${n}`);

  addBool("requireTokenExpiry", connectorText("providers.heroku.requireOAuthTokenExpiry"), params.requireTokenExpiry);
  addBool("requireShieldSpace", connectorText("providers.heroku.requireShieldPrivateSpace"), params.requireShieldSpace);
  addBool("requireShieldDataPlans", connectorText("providers.heroku.requireShieldDataPlans"), params.requireShieldDataPlans);
  addBool("requireProductionHa", connectorText("providers.heroku.requireProductionPostgresHA"), params.requireProductionHa);
  addBool("failOnDeprecatedStack", connectorText("providers.heroku.failOnDeprecatedStacks"), params.failOnDeprecatedStack);
  addBool("failOnAllowlistExceptions", connectorText("providers.heroku.failOnAddOnAllowlistExceptions"), params.failOnAllowlistExceptions);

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
    ["leaverGraceDays", connectorText("providers.heroku.leaverGraceDays")],
    ["minTeamAdmins", connectorText("providers.heroku.minimumTeamAdmins")],
    ["maxTeamAdmins", connectorText("providers.heroku.maximumTeamAdmins")],
    ["minEnterpriseManagers", connectorText("providers.heroku.minimumEnterpriseManagers")],
    ["maxEnterpriseManagers", connectorText("providers.heroku.maximumEnterpriseManagers")],
    ["maxPendingInvitationDays", connectorText("providers.heroku.maximumPendingInvitationDays")],
    ["maxTokenAgeDays", connectorText("providers.heroku.maximumTokenAgeDays")],
    ["minArchiveMonths", connectorText("providers.heroku.minimumArchiveRetentionMonths")],
    ["minCertDaysRemaining", connectorText("providers.heroku.minimumCertificateDaysRemaining")],
    ["minIpv4PrefixLength", connectorText("providers.heroku.minimumIPv4PrefixLength")],
  ];
  const parsed: Partial<Record<ParameterField, number | null>> = {};
  for (const [field, label] of intFields) {
    const result = parseOptionalInt(draft[field] as string);
    if (!result.ok) {
      return { field, message: connectorText("providers.heroku.mustBeAWholeNumberOf0Or", { v0: label }) };
    }
    parsed[field] = result.value;
  }
  const prefix = parsed.minIpv4PrefixLength;
  if (prefix !== null && prefix !== undefined && prefix > 32) {
    return { field: "minIpv4PrefixLength", message: connectorText("providers.heroku.minimumIPv4PrefixLengthMustBeBetween0") };
  }
  const minTeam = parsed.minTeamAdmins;
  const maxTeam = parsed.maxTeamAdmins;
  if (minTeam !== null && minTeam !== undefined && maxTeam !== null && maxTeam !== undefined && minTeam > maxTeam) {
    return { field: "maxTeamAdmins", message: connectorText("providers.heroku.maximumTeamAdminsMustBeAtLeastThe") };
  }
  const minEnt = parsed.minEnterpriseManagers;
  const maxEnt = parsed.maxEnterpriseManagers;
  if (minEnt !== null && minEnt !== undefined && maxEnt !== null && maxEnt !== undefined && minEnt > maxEnt) {
    return { field: "maxEnterpriseManagers", message: connectorText("providers.heroku.maximumEnterpriseManagersMustBeAtLeastThe") };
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
