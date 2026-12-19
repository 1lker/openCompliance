import { connectorCount, connectorText } from "../connectors/connectorText";
import type { components } from "../generated/schema";
import { tokenChecksScreen } from "./tokenChecks";

export const supabaseScreen = tokenChecksScreen<components["schemas"]["SupabaseConnection"]>({
  provider: "supabase",
  view: "supabase",
  path: "/api/connectors/supabase",
  tests: [
    ["supabase-org-admins-mfa", "supabase.supabaseOrganizationOwnersAndAdministratorsHaveMFAEnabled"],
    ["supabase-org-members-mfa", "supabase.everySupabaseOrganizationMemberHasMFAEnabled"],
    ["supabase-org-leavers-removed", "supabase.peopleRecordedAsHavingLeftInHRAre"],
    ["supabase-network-restrictions-applied", "supabase.databaseNetworkRestrictionsBlockUnrestrictedInternetAccess"],
    ["supabase-ssl-enforcement-enabled", "supabase.postgresSSLTLSEnforcementIsEnabledAndApplied"],
    ["supabase-database-backups-enabled", "supabase.automatedDatabaseBackupsAreActiveAndCompletingWithout"],
    ["supabase-security-advisor-rls-protected", "supabase.rowLevelSecurityAndDataAPIExposureChecks"],
    ["supabase-security-advisor-no-critical-findings", "supabase.noUnresolvedERRORLevelSupabaseSecurityAdvisorFindings"],
    ["supabase-storage-buckets-not-public", "supabase.noUnapprovedSupabaseStorageBucketIsPubliclyAccessible"],
    ["supabase-database-pitr-enabled", "supabase.pointInTimeRecoveryPITRIsActiveAnd"],
    ["supabase-auth-mfa-enabled", "supabase.projectSupabaseAuthEnablesMFAEnrollmentAndVerification"],
    ["supabase-auth-leaked-passwords", "supabase.authLeakedPasswords"],
    ["supabase-auth-password-length", "supabase.authPasswordLength"],
    ["supabase-auth-email-confirmation", "supabase.authEmailConfirmation"],
    ["supabase-auth-refresh-rotation", "supabase.authRefreshRotation"],
  ],
  accountLabel: "common.organization",
  accessDescription: "supabase.theReadOnlyScopedPersonalAccessTokenPermissions",
  refusedAdvice: "supabase.checksThatNeedItRecordInsufficientEvidenceUntil",
  consequence: "supabase.supabaseSecurityChecksCannotRunUntilAnAdministrator",
  tokenUnreadable: ["supabase.theScopedPersonalAccessTokenCouldNotBe", "supabase.nothingWasReadCheckThatOPENCOMPLIANCESUPABASE"],
  tokenRefused: ["supabase.supabaseRefusedTheScopedPersonalAccessToken", "supabase.nothingWasReadTheTokenMayHaveExpired2"],
  secretSetting: "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
  testsMeta: (count) => connectorText("providers.common.tests2", { v0: connectorCount(count) }),
});
