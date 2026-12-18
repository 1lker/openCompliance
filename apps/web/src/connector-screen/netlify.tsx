import { connectorText } from "../connectors/connectorText";
import type { components } from "../generated/schema";
import { tokenChecksScreen } from "./tokenChecks";

export const netlifyScreen = tokenChecksScreen<components["schemas"]["NetlifyConnection"]>({
  provider: "netlify",
  view: "netlify",
  path: "/api/connectors/netlify",
  tests: [
    ["netlify-owner-count", "netlify.netlifyTeamOwnerCountWithinAllowedRange"],
    ["netlify-owner-roster-approved", "netlify.onlyApprovedAccountsHoldTheNetlifyOwnerRole"],
    ["netlify-leavers-removed", "netlify.peopleWhoLeftAreRemovedFromNetlifyTeams"],
    ["netlify-account-audit-log-active", "netlify.netlifyTeamAuditLogIsActive"],
    ["netlify-site-https-enforced", "netlify.everyActiveNetlifySiteEnforcesHTTPS"],
    ["netlify-site-tls-certificate-valid", "netlify.everyNetlifyCustomDomainSiteHasAValid"],
    ["netlify-env-sensitive-vars-marked-secret", "netlify.sensitiveNetlifyEnvironmentVariablesAreMarkedSecret"],
    ["netlify-env-production-secrets-isolated", "netlify.productionNetlifySecretsAreIsolatedFromNonProduction"],
    ["netlify-secrets-scanning-not-disabled", "netlify.netlifyBuildTimeSecretScanningIsNotDisabled"],
    ["netlify-database-backups-current", "netlify.netlifyDatabaseBackupsAreCurrent"],
  ],
  accountLabel: "common.team",
  accessDescription: "netlify.theNetlifyTeamRolePermissionsEachReadNeeds",
  refusedAdvice: "netlify.checksThatNeedMissingRolePermissionsRecordInsufficient",
  consequence: "netlify.netlifySecurityChecksCannotRunUntilAnAdministrator",
  tokenUnreadable: ["common.theAPITokenCouldNotBeRead", "netlify.nothingWasReadCheckThatOPENCOMPLIANCENETLIFY"],
  tokenRefused: ["netlify.netlifyRefusedTheAPIToken", "netlify.nothingWasReadTheTokenMayHaveExpired"],
  secretSetting: "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
  isValid: (payload) => typeof payload.readOnlyWarning === "string",
  // Netlify has no read-only token: the server says so in its own words, and the page repeats them.
  advisory: (connection) => (connection.readOnlyWarning.trim().length > 0 ? {
    title: connectorText("providers.netlify.netlifyTokensAreNotReadOnly"),
    description: connection.readOnlyWarning,
  } : null),
});
