import { translate } from "../i18n/workspaceAdmin";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { tokenFailures } from "./accounts";

type Connection = components["schemas"]["OpenaiConnection"];

export const openaiScreen: ConnectorScreenDefinition<Connection> = {
  provider: "openai",
  view: "openai",
  path: "/api/connectors/openai",
  tests: [
    { ruleId: "openai.leaver-access", titleKey: "connections.openaiLeavers" },
    { ruleId: "openai.project-keys", titleKey: "connections.openaiKeys" },
    { ruleId: "openai.owner-count", titleKey: "connections.openaiOwners" },
  ],
  targetId: (connection) => connection.target,
  exactTarget: true,
  accountFacts: (connection) => [
    { label: translate("connections.organization"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.openaiSetup"); },
    get connectedDescription() { return translate("connections.openaiSetup"); },
    get refusedAdvice() { return translate("connections.openaiRefused"); },
  },
  get consequence() { return translate("connections.openaiRequired"); },
  runResult: (run, ruleId) => {
    const result = run.assessments.find((item) => item.ruleId === ruleId);
    return result ? { ...result, summary: null } : null;
  },
  failures: tokenFailures(() => providerDisplay.openai.label),
  secretSetting: "OPEN_COMPLIANCE_OPENAI_ADMIN_KEY_FILE",
  parameterNames: {
    get max_key_age_days() { return translate("connections.openaiAge"); },
    get max_owners() { return translate("connections.openaiCount"); },
    get leaver_grace_days() { return translate("connections.openaiGrace"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
};
