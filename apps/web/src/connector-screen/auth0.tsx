import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import type { components } from "../generated/schema";
import { providerDisplay } from "../connectors/providerDisplay";
import { Facts, MachineText, Region, RegisterTable } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { ConnectorScreenDefinition } from "./definition";
import { Quiet, RunFigures } from "./parts";

type Connection = components["schemas"]["Auth0Connection"];
type Assessment = components["schemas"]["Auth0MfaAssessment"];
type Factor = components["schemas"]["Auth0FactorResult"];

const RULE_ID = "auth0.mfa-required";
const SECRET_FILE = "OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE";

const POLICY_KEYS: Record<Assessment["policy"], string> = {
  always: "connections.auth0PolicyAlways",
  adaptive: "connections.auth0PolicyAdaptive",
  never: "connections.auth0PolicyNever",
  unrecognized: "connections.auth0PolicyUnrecognized",
  not_read: "connections.auth0PolicyNotRead",
};

function policyText(policy: Assessment["policy"]): string {
  return translate(POLICY_KEYS[policy]);
}

function factorState(factor: Factor): "enabled" | "fallback" | "off" {
  if (!factor.enabled) return "off";
  return factor.counts ? "enabled" : "fallback";
}

function FactorsTable({ factors }: { factors: readonly Factor[] }) {
  const { t } = useTranslation("workspace-admin");
  const columns: TableColumn<Factor>[] = [
    { key: "name", header: t("connections.auth0Factor"), width: proportional(1.4, { minWidth: 0 }), renderCell: (factor) => <MachineText>{factor.name}</MachineText> },
    { key: "enabled", header: t("connections.auth0State"), width: proportional(1, { minWidth: 0 }), renderCell: (factor) => <LifecycleText kind="auth0_factor" state={factorState(factor)} /> },
  ];
  return <RegisterTable kind="log" aria-label={t("connections.auth0Factors")} data={factors} idKey="name" columns={columns} />;
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  const title = t("connections.auth0Title");
  const label = providerDisplay.auth0.label;
  if (assessment === null) {
    return (
      <Region title={title}>
        <Quiet>{t(connection.disconnected ? "connections.reconnectRun" : "connections.startRun", { label })}</Quiet>
      </Region>
    );
  }
  // Figures only when both reads completed: an unread factor list must not read as "0 second factors".
  const unread = assessment.coverage !== "complete";
  return (
    <Region title={title}>
      {unread ? (
        <Quiet>{assessment.reason.trim() || t("connections.auth0Failed")}</Quiet>
      ) : (
        <>
          <RunFigures
            label={t("connections.auth0Latest")}
            figures={[{ label: t("connections.auth0SecondFactors"), value: assessment.secondFactors, always: true }]}
          />
          {assessment.factors.length > 0 ? <FactorsTable factors={assessment.factors} /> : <Quiet>{t("connections.auth0NoFactors")}</Quiet>}
        </>
      )}
      <Facts placement="page" aria-label={t("connections.properties", { title })}>
        <MetadataListItem label={t("connections.auth0Policy")}>{policyText(assessment.policy)}</MetadataListItem>
      </Facts>
    </Region>
  );
}

export const auth0Screen: ConnectorScreenDefinition<Connection> = {
  provider: "auth0",
  view: "auth0",
  path: "/api/connectors/auth0",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.auth0Rule" }],
  targetId: (connection) => connection.scopeId,
  accountFacts: (connection) => [
    { label: translate("connections.auth0Tenant"), value: connection.scopeId ? <MachineText>{connection.scopeId}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.auth0Setup"); },
    get connectedDescription() { return translate("connections.auth0Access"); },
    get refusedAdvice() { return translate("connections.auth0Refused"); },
  },
  get consequence() { return translate("connections.auth0Required"); },
  runResult: (run, ruleId) => {
    if (ruleId !== RULE_ID) return null;
    const { assessment } = run;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId: run.checkId,
      summary: assessment.coverage === "complete" && assessment.policy !== "not_read"
        ? translate("connections.auth0Summary", { policy: policyText(assessment.policy), count: assessment.secondFactors })
        : null,
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.tailscaleSecretUnreadable"); },
      get description() { return translate("connections.auth0SecretHint"); },
    },
    token_refused: {
      get title() { return translate("connections.auth0Denied"); },
      get description() { return translate("connections.auth0DeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.auth0Offline"); },
      get description() { return translate("connections.auth0OfflineHint"); },
    },
  },
  secretSetting: SECRET_FILE,
  parameterNames: {},
  unsetParameterAdvice: "",
  Details,
};
