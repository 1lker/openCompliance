import type { components } from "../generated/schema";
import { translate } from "../i18n/workspaceAdmin";
import { MachineText } from "../ui/layout";
import { providerDisplay } from "../connectors/providerDisplay";
import { tokenFailures } from "./accounts";
import type { ConnectorScreenDefinition } from "./definition";

type Connection = components["schemas"]["OciConnection"];

export const ociScreen: ConnectorScreenDefinition<Connection> = {
  provider: "oci",
  view: "oci",
  path: "/api/connectors/oci",
  tests: [
    { ruleId: "oci.user-mfa", titleKey: "connections.ociMfa" },
    { ruleId: "oci.api-key-age", titleKey: "connections.ociAge" },
    { ruleId: "oci.private-buckets", titleKey: "connections.ociBuckets" },
    { ruleId: "oci.audit-retention", titleKey: "connections.ociRetention" },
    { ruleId: "oci.cloud-guard", titleKey: "connections.ociGuard" },
  ],
  targetId: (connection) => connection.target,
  exactTarget: true,
  accountFacts: (connection) => [
    { label: translate("connections.ociScope"), value: connection.target ? <MachineText>{connection.target}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.ociSetup"); },
    get connectedDescription() { return translate("connections.ociReads"); },
    get refusedAdvice() { return translate("connections.ociRefused"); },
  },
  get consequence() { return translate("connections.ociRequired"); },
  runResult: (run, ruleId) => {
    const assessment = run.assessments.find((item) => item.ruleId === ruleId);
    return assessment ? { ...assessment, summary: null } : null;
  },
  failures: {
    ...tokenFailures(() => providerDisplay.oci.label),
    secret_unreadable: {
      get title() { return translate("connections.ociUnreadable"); },
      get description() { return translate("connections.ociPem"); },
    },
    token_refused: {
      get title() { return translate("connections.refused", { label: providerDisplay.oci.label }); },
      get description() { return translate("connections.ociSignature"); },
    },
  },
  secretSetting: "OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE",
  parameterNames: {
    get max_key_age_days() { return translate("connections.ociMaxAge"); },
    get min_retention_days() { return translate("connections.ociMinRetention"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
};
