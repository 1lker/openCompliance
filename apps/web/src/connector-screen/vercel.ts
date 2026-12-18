import type { components } from "../generated/schema";
import { tokenChecksScreen } from "./tokenChecks";

export const vercelScreen = tokenChecksScreen<components["schemas"]["VercelConnection"]>({
  provider: "vercel",
  view: "vercel",
  path: "/api/connectors/vercel",
  tests: [
    ["vercel-team-owner-count", "vercel.vercelTeamOwnerCountWithinAllowedRange"],
    ["vercel-leavers-removed", "vercel.peopleWhoLeftAreRemovedFromTheVercel"],
    ["vercel-saml-sso-enforced", "vercel.samlSingleSignOnEnforcedOnTheVercel"],
    ["vercel-audit-log-drain-enabled-and-healthy", "vercel.enterpriseAuditLogDrainEnabledAndHealthy"],
    ["vercel-waf-enabled", "vercel.vercelWebApplicationFirewallEnabledOnEveryProject"],
    ["vercel-preview-deployment-protection", "vercel.previewDeploymentsProtectedOnEveryNonExemptProject"],
    ["vercel-git-fork-protection", "vercel.gitForkProtectionEnabledOnEveryGitConnected"],
    ["vercel-tls-certificates-valid", "vercel.activeTLSCertificatesValidForCustomDomains"],
    ["vercel-env-no-readable-secrets", "vercel.noSecretEnvironmentVariableStoredReadableOrPlaintext"],
    ["vercel-production-secrets-separated", "vercel.productionSecretsSeparatedFromPreviewAndDevelopment"],
  ],
  accountLabel: "common.team",
  accessDescription: "vercel.theReadOnlyPermissionsTheTeamScopedAccess",
  refusedAdvice: "vercel.checksThatNeedThesePermissionsRecordInsufficientEvidence",
  consequence: "vercel.vercelSecurityChecksCannotRunUntilAnAdministrator",
  tokenUnreadable: ["common.theAPITokenCouldNotBeRead", "vercel.nothingWasReadCheckThatOPENCOMPLIANCEVERCEL"],
  tokenRefused: ["vercel.vercelRefusedTheAPIToken", "vercel.nothingWasReadTheTokenMayHaveExpired3"],
  revoked: ["vercel.vercelRefusedTheAPIToken", "vercel.theTokenMayHaveExpiredOrBeenRevoked"],
  secretSetting: "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
});
