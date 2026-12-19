import { translate } from "../i18n/workspaceAdmin";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { tokenFailures } from "./accounts";

type Connection = components["schemas"]["PosthogConnection"];

export const posthogScreen: ConnectorScreenDefinition<Connection> = {
  provider: "posthog",
  view: "posthog",
  path: "/api/connectors/posthog",
  tests: [
    { ruleId: "posthog.privileged-two-factor", titleKey: "connections.posthogRule0" },
    { ruleId: "posthog.require-two-factor", titleKey: "connections.posthogRule1" },
    { ruleId: "posthog.restrict-invitations", titleKey: "connections.posthogRule2" },
    { ruleId: "posthog.domain-sso", titleKey: "connections.posthogRule3" },
    { ruleId: "posthog.discard-ips", titleKey: "connections.posthogRule4" },
    { ruleId: "posthog.recording-disabled", titleKey: "connections.posthogRule5" },
    { ruleId: "posthog.event-retention", titleKey: "connections.posthogRule6" },
    { ruleId: "posthog.default-access", titleKey: "connections.posthogRule7" },
  ],
  targetId: (connection) => connection.target,
  exactTarget: true,
  accountFacts: (connection) => [
    { label: translate("connections.organization"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions.map((grant) => ({
      ...grant,
      purpose: grant.permission === "organization:read" ? translate("connections.posthogOrg")
        : grant.permission === "access_control:read" ? translate("connections.posthogAccess")
        : grant.permission === "organization_member:read" ? translate("connections.posthogMembers") : translate("connections.posthogProject"),
    })),
    noun: "permission",
    get setupDescription() { return translate("connections.posthogSetup"); },
    get connectedDescription() { return translate("connections.tokenAccess"); },
    get refusedAdvice() { return translate("connections.posthogRefused"); },
  },
  get consequence() { return translate("connections.posthogRequired"); },
  runResult: (run, ruleId) => {
    const assessment = run.assessments.find((item) => item.ruleId === ruleId);
    return assessment ? { ...assessment, missingParameters: [], summary: null } : null;
  },
  failures: tokenFailures(() => providerDisplay.posthog.label),
  secretSetting: "OPEN_COMPLIANCE_POSTHOG_AUTH_TOKEN_FILE",
  parameterNames: {},
  get unsetParameterAdvice() { return translate("connections.unset"); },
};
