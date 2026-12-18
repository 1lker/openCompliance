import type { components } from "../generated/schema";
import { translate } from "../i18n/workspaceAdmin";
import { MachineText } from "../ui/layout";
import { tokenFailures } from "./accounts";
import type { ConnectorScreenDefinition } from "./definition";

type Connection = components["schemas"]["AnthropicConnection"];

export const anthropicScreen: ConnectorScreenDefinition<Connection> = {
  provider: "anthropic",
  view: "anthropic",
  path: "/api/connectors/anthropic",
  tests: [
    { ruleId: "anthropic.leavers-removed", titleKey: "connections.anthropicLeavers" },
    { ruleId: "anthropic.api-keys", titleKey: "connections.anthropicKeys" },
  ],
  targetId: (connection) => connection.target,
  exactTarget: true,
  accountFacts: (connection) => [
    { label: translate("connections.organization"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.anthropicSetup"); },
    get connectedDescription() { return translate("connections.anthropicSetup"); },
    cautionInDescription: true,
    get refusedAdvice() { return translate("connections.anthropicRefused"); },
  },
  get consequence() { return translate("connections.anthropicRequired"); },
  runResult: (run, ruleId) => {
    const result = run.results.find(({ assessment }) => assessment.ruleId === ruleId);
    if (!result) return null;
    const { assessment, checkId } = result;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId,
      summary: assessment.failingResources.length
        ? translate("connections.anthropicFailed", { count: assessment.failingResources.length })
        : null,
    };
  },
  failures: tokenFailures(() => translate("connections.anthropic")),
  secretSetting: "OPEN_COMPLIANCE_ANTHROPIC_ADMIN_KEY_FILE",
  parameterNames: {
    get leaver_grace_days() { return translate("connections.anthropicGrace"); },
    get max_roster_age_days() { return translate("connections.anthropicRoster"); },
    get max_key_age_days() { return translate("connections.anthropicAge"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
};
