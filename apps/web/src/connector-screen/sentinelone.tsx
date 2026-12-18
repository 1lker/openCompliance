import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { Trans, useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import type { components } from "../generated/schema";
import { DateText } from "../ui/DateText";
import { InlineFacts, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { Text } from "@astryxdesign/core/Text";
import type { ConnectorScreenDefinition } from "./definition";
import { daysText, listText, NamedCell, Quiet, RunFigures, RunRegion } from "./parts";

type Connection = components["schemas"]["SentineloneConnection"];
type Agent = components["schemas"]["SentineloneAgentResult"];

const RULE_ID = "sentinelone.agent-protection-enabled";
const TOKEN_FILE = "OPEN_COMPLIANCE_SENTINELONE_API_TOKEN_FILE";

function agentName(agent: Agent): string {
  return agent.computerName?.trim() || agent.serialNumber?.trim() || translate("connections.sentineloneAgentId", { id: agent.agentId });
}

const ORDER: Record<Agent["standing"], number> = {
  disabled: 0, detect_only: 1, not_reported: 2, stale: 3, not_decided: 4, protected: 5, out_of_scope: 6,
};

function AgentsTable({ agents }: { agents: readonly Agent[] }) {
  const { t } = useTranslation("workspace-admin");
  const system = (agent: Agent) => [agent.osName, agent.machineType].filter(Boolean).join(" · ") || null;
  const active = (agent: Agent) => (agent.lastActive ? <DateText value={agent.lastActive} withTime /> : <Quiet>{t("connections.never")}</Quiet>);
  const standing = (agent: Agent) => <LifecycleText kind="sentinelone_protection" state={agent.standing} />;
  const columns: TableColumn<Agent>[] = [
    {
      key: "agentId", header: t("connections.endpoint"), width: proportional(1.5, { minWidth: 0 }),
      renderCell: (agent) => <NamedCell name={agentName(agent)} id={agent.computerName ? agent.serialNumber : null} />,
    },
    { key: "siteName", header: t("connections.sentineloneSite"), width: proportional(0.9, { minWidth: 0 }), renderCell: (agent) => agent.siteName ?? <Quiet>{t("connections.sentineloneNoSite")}</Quiet> },
    { key: "osName", header: t("connections.system"), width: proportional(1.1, { minWidth: 0 }), renderCell: (agent) => system(agent) ?? <Quiet>{t("connections.notReported")}</Quiet> },
    { key: "lastActive", header: t("connections.sentineloneLastActive"), width: proportional(1.1, { minWidth: 0 }), renderCell: active },
    { key: "standing", header: t("connections.sentineloneProtection"), width: proportional(1.2, { minWidth: 0 }), renderCell: standing },
  ];
  const narrowColumns: TableColumn<Agent>[] = [{
    key: "agentId", header: t("connections.endpoint"), width: proportional(1),
    renderCell: (agent) => (
      <TightStack>
        <Text weight="semibold">{agentName(agent)}</Text>
        <InlineFacts
          items={[
            agent.computerName && agent.serialNumber ? <MachineText type="supporting" color="secondary">{agent.serialNumber}</MachineText> : null,
            agent.siteName,
            system(agent),
            agent.lastActive ? <Trans ns="workspace-admin" i18nKey="connections.sentineloneActiveDate" components={{ date: <DateText value={agent.lastActive} withTime /> }} /> : t("connections.sentineloneNeverActive"),
          ]}
        />
        {standing(agent)}
      </TightStack>
    ),
  }];
  return (
    <RegisterTable kind="log" aria-label={t("connections.sentineloneEndpoints")} data={agents} idKey="agentId" columns={columns} narrowColumns={narrowColumns} />
  );
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  const agents = (assessment?.agents ?? [])
    .filter((agent) => agent.standing !== "out_of_scope")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || agentName(a).localeCompare(agentName(b), "en"));
  const unread = assessment !== null && assessment.coverage === "unknown";
  return (
    <RunRegion
      provider="sentinelone"
      title={t("connections.sentineloneEndpointsTitle")}
      ruleId={RULE_ID}
      hasRun={assessment !== null}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.sentineloneWindow"), value: daysText(connection.parameters.maxDaysSinceLastActive) },
        { label: t("connections.sentineloneExcluded"), value: listText(connection.parameters.excludedMachineTypes) },
      ]}
    >
      {assessment && (unread ? (
        <Quiet>{assessment.reason.trim() || t("connections.sentineloneEndpointsFailed")}</Quiet>
      ) : (
        <>
          <RunFigures
            label={t("connections.sentineloneProtectionLatest")}
            figures={[
              { label: t("connections.sentineloneProtected"), value: assessment.protected, of: assessment.inScope, unit: t("connections.sentineloneEndpointUnit"), bar: true, always: true },
              { label: t("connections.sentineloneNotProtected"), value: assessment.notProtected },
              { label: t("connections.undecided"), value: assessment.undecided },
            ]}
          />
          {agents.length > 0 ? <AgentsTable agents={agents} /> : <Quiet>{t("connections.sentineloneNoEndpoints")}</Quiet>}
        </>
      ))}
    </RunRegion>
  );
}

export const sentineloneScreen: ConnectorScreenDefinition<Connection> = {
  provider: "sentinelone",
  view: "sentinelone",
  path: "/api/connectors/sentinelone",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.sentineloneRule" }],
  targetId: (connection) => connection.scopeId,
  accountFacts: (connection) => [
    { label: translate("connections.sentineloneConsole"), value: connection.scopeId ? <MachineText>{connection.scopeId}</MachineText> : translate("connections.unavailable") },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.sentineloneSetup"); },
    get connectedDescription() { return translate("connections.sentineloneAccess"); },
    get refusedAdvice() { return translate("connections.sentineloneRefused"); },
  },
  get consequence() { return translate("connections.sentineloneRequired"); },
  runResult: (run, ruleId) => {
    if (ruleId !== RULE_ID) return null;
    const { assessment } = run;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId: run.checkId,
      summary: assessment.coverage !== "unknown" && assessment.inScope > 0
        ? translate("connections.sentineloneProtectedSummary", { number: formatInlineCount(assessment.protected), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.tokenUnreadable"); },
      get description() { return translate("connections.sentineloneTokenHint"); },
    },
    token_refused: {
      get title() { return translate("connections.sentineloneDenied"); },
      get description() { return translate("connections.sentineloneDeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.sentineloneOffline"); },
      get description() { return translate("connections.sentineloneOfflineHint"); },
    },
  },
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get maxDaysSinceLastActive() { return translate("connections.sentineloneWindow"); },
    get max_days_since_last_active() { return translate("connections.sentineloneWindow"); },
    get excludedMachineTypes() { return translate("connections.sentineloneExcluded"); },
    get excluded_machine_types() { return translate("connections.sentineloneExcluded"); },
  },
  get unsetParameterAdvice() { return translate("connections.sentineloneUnset"); },
  Details,
};
