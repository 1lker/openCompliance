import { connectorText } from "../connectors/connectorText";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import type { ConnectorScreenDefinition } from "./definition";

type Connection = components["schemas"]["VercelConnection"];

const NS = "evidence-connectors:providers.vercel";

/** The ten Vercel security tests each run records, in the order they are listed. */
const TESTS = [
  { ruleId: "vercel-team-owner-count", titleKey: `${NS}.vercelTeamOwnerCountWithinAllowedRange` },
  { ruleId: "vercel-leavers-removed", titleKey: `${NS}.peopleWhoLeftAreRemovedFromTheVercel` },
  { ruleId: "vercel-saml-sso-enforced", titleKey: `${NS}.samlSingleSignOnEnforcedOnTheVercel` },
  { ruleId: "vercel-audit-log-drain-enabled-and-healthy", titleKey: `${NS}.enterpriseAuditLogDrainEnabledAndHealthy` },
  { ruleId: "vercel-waf-enabled", titleKey: `${NS}.vercelWebApplicationFirewallEnabledOnEveryProject` },
  { ruleId: "vercel-preview-deployment-protection", titleKey: `${NS}.previewDeploymentsProtectedOnEveryNonExemptProject` },
  { ruleId: "vercel-git-fork-protection", titleKey: `${NS}.gitForkProtectionEnabledOnEveryGitConnected` },
  { ruleId: "vercel-tls-certificates-valid", titleKey: `${NS}.activeTLSCertificatesValidForCustomDomains` },
  { ruleId: "vercel-env-no-readable-secrets", titleKey: `${NS}.noSecretEnvironmentVariableStoredReadableOrPlaintext` },
  { ruleId: "vercel-production-secrets-separated", titleKey: `${NS}.productionSecretsSeparatedFromPreviewAndDevelopment` },
] as const;

const TOKEN_REFUSED = {
  get title() { return connectorText("providers.vercel.vercelRefusedTheAPIToken"); },
  get description() { return connectorText("providers.vercel.nothingWasReadTheTokenMayHaveExpired3"); },
};

export const vercelScreen: ConnectorScreenDefinition<Connection> = {
  provider: "vercel",
  view: "vercel",
  path: "/api/connectors/vercel",
  tests: TESTS,
  targetId: (connection) => connection.target,
  accountFacts: (connection) => [{
    label: connectorText("providers.common.team"),
    value: connection.target ? <MachineText>{connection.target}</MachineText> : connectorText("providers.common.notAvailable"),
  }],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return connectorText("providers.vercel.theReadOnlyPermissionsTheTeamScopedAccess"); },
    get connectedDescription() { return connectorText("providers.vercel.theReadOnlyPermissionsTheTeamScopedAccess"); },
    get refusedAdvice() { return connectorText("providers.vercel.checksThatNeedThesePermissionsRecordInsufficientEvidence"); },
  },
  get consequence() { return connectorText("providers.vercel.vercelSecurityChecksCannotRunUntilAnAdministrator"); },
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
      get description() { return connectorText("providers.vercel.nothingWasReadCheckThatOPENCOMPLIANCEVERCEL"); },
    },
    token_refused: TOKEN_REFUSED,
  },
  revoked: {
    get title() { return connectorText("providers.vercel.vercelRefusedTheAPIToken"); },
    get description() { return connectorText("providers.vercel.theTokenMayHaveExpiredOrBeenRevoked"); },
  },
  secretSetting: "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
  parameterNames: {},
  unsetParameterAdvice: "",
};
