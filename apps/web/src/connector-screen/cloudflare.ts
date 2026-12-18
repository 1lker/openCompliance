import type { components } from "../generated/schema";
import { tokenChecksScreen } from "./tokenChecks";

export const cloudflareScreen = tokenChecksScreen<components["schemas"]["CloudflareConnection"]>({
  provider: "cloudflare",
  view: "cloudflare",
  path: "/api/connectors/cloudflare",
  tests: [
    ["cloudflare-account-2fa-enforced", "cloudflare.cloudflareAccountEnforcesTwoFactorAuthentication"],
    ["cloudflare-admins-2fa", "cloudflare.cloudflareAdministratorsHaveTwoFactorAuthenticationEnabled"],
    ["cloudflare-all-members-2fa", "cloudflare.everyActiveCloudflareMemberHasTwoFactorAuthentication"],
    ["cloudflare-super-admin-count", "cloudflare.cloudflareSuperAdministratorCountWithinAllowedRange"],
    ["cloudflare-leavers-removed", "cloudflare.departedPersonnelAreRemovedFromTheCloudflareAccount"],
    ["cloudflare-audit-logs-active", "cloudflare.cloudflareAccountAuditLogsV2AreActiveAnd"],
    ["cloudflare-ssl-mode-full-strict", "cloudflare.activeCloudflareZonesEnforceFullStrictSSLTLS"],
    ["cloudflare-always-use-https", "cloudflare.activeCloudflareZonesEnableAlwaysUseHTTPS"],
    ["cloudflare-min-tls-version", "cloudflare.activeCloudflareZonesEnforceMinimumTLS12"],
    ["cloudflare-waf-managed-rules-enabled", "cloudflare.cloudflareWAFManagedRulesetsAreDeployedAndEnforcing"],
  ],
  accountLabel: "common.account",
  accessDescription: "cloudflare.theReadOnlyPermissionsTheAccountAPIToken",
  refusedAdvice: "cloudflare.checksThatNeedItRecordInsufficientEvidenceUntil",
  consequence: "cloudflare.cloudflareSecurityChecksCannotRunUntilAnAdministrator",
  tokenUnreadable: ["cloudflare.theAccountAPITokenCouldNotBeRead", "cloudflare.nothingWasReadCheckThatOPENCOMPLIANCECLOUDFLARE"],
  tokenRefused: ["cloudflare.cloudflareRefusedTheAccountAPIToken", "cloudflare.nothingWasReadTheTokenMayHaveExpired2"],
  secretSetting: "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
});
