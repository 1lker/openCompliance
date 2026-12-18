import { connectorText } from "../connectors/connectorText";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import type { ConnectorScreenDefinition } from "./definition";

type Connection = components["schemas"]["NetlifyConnection"];

const NS = "evidence-connectors:providers.netlify";

/** Every Netlify test a run records, in the order they are listed. */
const TESTS = [
  { ruleId: "netlify-owner-count", titleKey: `${NS}.netlifyTeamOwnerCountWithinAllowedRange` },
  { ruleId: "netlify-owner-roster-approved", titleKey: `${NS}.onlyApprovedAccountsHoldTheNetlifyOwnerRole` },
  { ruleId: "netlify-leavers-removed", titleKey: `${NS}.peopleWhoLeftAreRemovedFromNetlifyTeams` },
  { ruleId: "netlify-account-audit-log-active", titleKey: `${NS}.netlifyTeamAuditLogIsActive` },
  { ruleId: "netlify-site-https-enforced", titleKey: `${NS}.everyActiveNetlifySiteEnforcesHTTPS` },
  { ruleId: "netlify-site-tls-certificate-valid", titleKey: `${NS}.everyNetlifyCustomDomainSiteHasAValid` },
  { ruleId: "netlify-env-sensitive-vars-marked-secret", titleKey: `${NS}.sensitiveNetlifyEnvironmentVariablesAreMarkedSecret` },
  { ruleId: "netlify-env-production-secrets-isolated", titleKey: `${NS}.productionNetlifySecretsAreIsolatedFromNonProduction` },
  { ruleId: "netlify-secrets-scanning-not-disabled", titleKey: `${NS}.netlifyBuildTimeSecretScanningIsNotDisabled` },
  { ruleId: "netlify-database-backups-current", titleKey: `${NS}.netlifyDatabaseBackupsAreCurrent` },
] as const;

export const netlifyScreen: ConnectorScreenDefinition<Connection> = {
  provider: "netlify",
  view: "netlify",
  path: "/api/connectors/netlify",
  tests: TESTS,
  targetId: (connection) => connection.target,
  accountFacts: (connection) => [{
    label: connectorText("providers.common.team"),
    value: connection.target ? <MachineText>{connection.target}</MachineText> : connectorText("providers.common.notAvailable"),
  }],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return connectorText("providers.netlify.theNetlifyTeamRolePermissionsEachReadNeeds"); },
    get connectedDescription() { return connectorText("providers.netlify.theNetlifyTeamRolePermissionsEachReadNeeds"); },
    get refusedAdvice() { return connectorText("providers.netlify.checksThatNeedMissingRolePermissionsRecordInsufficient"); },
  },
  get consequence() { return connectorText("providers.netlify.netlifySecurityChecksCannotRunUntilAnAdministrator"); },
  runResult: (run, ruleId) => {
    const check = run.checks.find((item) => item.ruleId === ruleId);
    return check ? {
      outcome: check.outcome,
      coverage: check.coverage,
      coverageReasons: check.coverageReasons,
      missingParameters: [],
      checkId: check.checkId,
      summary: null,
    } : null;
  },
  failures: {
    token_unreadable: {
      get title() { return connectorText("providers.common.theAPITokenCouldNotBeRead"); },
      get description() { return connectorText("providers.netlify.nothingWasReadCheckThatOPENCOMPLIANCENETLIFY"); },
    },
    token_refused: {
      get title() { return connectorText("providers.netlify.netlifyRefusedTheAPIToken"); },
      get description() { return connectorText("providers.netlify.nothingWasReadTheTokenMayHaveExpired"); },
    },
  },
  // Netlify has no read-only token: the server says so in its own words, and the page repeats them.
  advisory: (connection) => (connection.readOnlyWarning.trim().length > 0 ? {
    title: connectorText("providers.netlify.netlifyTokensAreNotReadOnly"),
    description: connection.readOnlyWarning,
  } : null),
  secretSetting: "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
  parameterNames: {},
  unsetParameterAdvice: "",
};
