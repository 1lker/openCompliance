import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import type { components } from "../generated/schema";
import { MachineText } from "../ui/layout";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorScreenDefinition } from "./definition";
import { tokenFailures } from "./accounts";

type Connection = components["schemas"]["KubernetesConnection"];

const tests = [
  { ruleId: "kubernetes.cluster-admin-bindings", titleKey: "connections.kubernetesBindings" },
  { ruleId: "kubernetes.network-policies", titleKey: "connections.kubernetesPolicies" },
  { ruleId: "kubernetes.privileged-pods", titleKey: "connections.kubernetesPods" },
  { ruleId: "kubernetes.pod-security", titleKey: "connections.kubernetesLabels" },
  { ruleId: "kubernetes.secrets-encryption", titleKey: "connections.kubernetesSecrets" },
];

export const kubernetesScreen: ConnectorScreenDefinition<Connection> = {
  provider: "kubernetes",
  view: "kubernetes",
  path: "/api/connectors/kubernetes",
  tests,
  exactTarget: true,
  targetId: (connection) => connection.target,
  accountFacts: (connection) => [
    { label: translate("connections.kubernetesCluster"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.kubernetesSetup"); },
    get connectedDescription() { return translate("connections.kubernetesUnknown"); },
    get refusedAdvice() { return translate("connections.kubernetesRefused"); },
  },
  get consequence() { return translate("connections.kubernetesRequired"); },
  runResult: (run, ruleId) => {
    const index = tests.findIndex((test) => test.ruleId === ruleId);
    const assessment = run.assessments[index];
    const checkId = run.checkIds[index];
    if (!assessment || !checkId) return null;
    return {
      ...assessment,
      checkId,
      missingParameters: [],
      summary: ruleId === "kubernetes.secrets-encryption" ? translate("connections.kubernetesUnknown")
        : assessment.coverage === "unknown" ? null : translate("connections.kubernetesCount", {
          total: formatInlineCount(assessment.examined), number: formatInlineCount(assessment.failing.length),
        }),
    };
  },
  failures: tokenFailures(() => providerDisplay.kubernetes.label),
  secretSetting: "OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE",
  parameterNames: {},
  get unsetParameterAdvice() { return translate("connections.unset"); },
};
