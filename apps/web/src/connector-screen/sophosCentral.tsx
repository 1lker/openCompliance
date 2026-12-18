import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { Trans, useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { components } from "../generated/schema";
import { DateText } from "../ui/DateText";
import { FoldedRows, InlineFacts, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { ConnectorScreenDefinition } from "./definition";
import { daysText, listText, NamedCell, Quiet, RunFigures, RunRegion } from "./parts";

type Connection = components["schemas"]["SophosCentralConnection"];
type Computer = components["schemas"]["SophosCentralComputerResult"];
type Endpoint = components["schemas"]["SophosCentralUnmatchedEndpoint"];

const RULE_ID = "sophos-central-sensor-coverage";
const SECRET_FILE = "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE";

const PLATFORMS: Record<Computer["platform"], string> = {
  get macos() { return translate("connections.mac"); },
  get windows() { return translate("connections.windows"); },
  get linux() { return translate("connections.linux"); },
  get ios() { return translate("connections.ios"); },
  get ipados() { return translate("connections.ipad"); },
  get android() { return translate("connections.android"); },
  get chromeos() { return translate("connections.chrome"); },
  get other() { return translate("connections.other"); },
};

const ORDER: Record<Computer["standing"], number> = {
  unmatched: 0, unhealthy: 1, stale: 2, ambiguous: 3, health_unknown: 4, last_seen_unknown: 5, no_match_key: 6,
  platform_unknown: 7, not_decided: 8, covered: 9, excluded: 10, out_of_scope: 11,
};

function computerName(computer: Computer): string {
  return computer.hostname?.trim() || computer.serialNumber?.trim() || computer.deviceId;
}

function ComputersTable({ computers }: { computers: readonly Computer[] }) {
  const { t } = useTranslation("workspace-admin");
  const matched = (computer: Computer) => (
    computer.matchedBy === "serial" ? t("connections.serial") : computer.matchedBy === "hostname" ? t("connections.hostname") : null
  );
  const seen = (computer: Computer) => (computer.lastSeenAt ? <DateText value={computer.lastSeenAt} withTime /> : null);
  const standing = (computer: Computer) => <LifecycleText kind="sophos_central_computer" state={computer.standing} />;
  const columns: TableColumn<Computer>[] = [
    {
      key: "deviceId", header: t("connections.computer"), width: proportional(1.5, { minWidth: 0 }),
      renderCell: (computer) => <NamedCell name={computerName(computer)} id={computer.hostname ? computer.serialNumber : null} />,
    },
    { key: "platform", header: t("connections.platform"), width: proportional(0.8, { minWidth: 0 }), renderCell: (computer) => PLATFORMS[computer.platform] },
    { key: "matchedBy", header: t("connections.matched"), width: proportional(0.9, { minWidth: 0 }), renderCell: (computer) => matched(computer) ?? <Quiet>{t("connections.noMatch")}</Quiet> },
    { key: "lastSeenAt", header: t("connections.sensorLast"), width: proportional(1.1, { minWidth: 0 }), renderCell: (computer) => seen(computer) ?? <Quiet>{t("connections.notReported")}</Quiet> },
    { key: "standing", header: t("connections.protection"), width: proportional(1.2, { minWidth: 0 }), renderCell: standing },
  ];
  const narrowColumns: TableColumn<Computer>[] = [{
    key: "deviceId", header: t("connections.computer"), width: proportional(1),
    renderCell: (computer) => (
      <TightStack>
        <Text weight="semibold">{computerName(computer)}</Text>
        <InlineFacts
          items={[
            computer.hostname && computer.serialNumber
              ? <MachineText type="supporting" color="secondary">{computer.serialNumber}</MachineText> : null,
            PLATFORMS[computer.platform],
            computer.lastSeenAt ? <Trans ns="workspace-admin" i18nKey="connections.sensorDate" components={{ date: <DateText value={computer.lastSeenAt} withTime /> }} /> : null,
          ]}
        />
        {standing(computer)}
      </TightStack>
    ),
  }];
  return (
    <RegisterTable kind="log" aria-label={t("connections.sophosComputers")} data={computers} idKey="deviceId" columns={columns} narrowColumns={narrowColumns} />
  );
}

function EndpointsTable({ endpoints }: { endpoints: readonly Endpoint[] }) {
  const { t } = useTranslation("workspace-admin");
  const columns: TableColumn<Endpoint>[] = [
    {
      key: "id", header: t("connections.endpoint"), width: proportional(1.5, { minWidth: 0 }),
      renderCell: (endpoint) => <NamedCell name={endpoint.hostname?.trim() || endpoint.id} id={endpoint.serialNumber} />,
    },
    { key: "osPlatform", header: t("connections.platform"), width: proportional(0.8, { minWidth: 0 }), renderCell: (endpoint) => endpoint.osPlatform ?? <Quiet>{t("connections.notReported")}</Quiet> },
    {
      key: "lastSeenAt", header: t("connections.lastSeen"), width: proportional(1.1, { minWidth: 0 }),
      renderCell: (endpoint) => (endpoint.lastSeenAt ? <DateText value={endpoint.lastSeenAt} withTime /> : <Quiet>{t("connections.notReported")}</Quiet>),
    },
  ];
  const narrowColumns: TableColumn<Endpoint>[] = [{
    key: "id", header: t("connections.endpoint"), width: proportional(1),
    renderCell: (endpoint) => (
      <TightStack>
        <Text weight="semibold">{endpoint.hostname?.trim() || endpoint.id}</Text>
        <InlineFacts
          items={[
            endpoint.osPlatform,
            endpoint.lastSeenAt ? <Trans ns="workspace-admin" i18nKey="connections.seenDate" components={{ date: <DateText value={endpoint.lastSeenAt} withTime /> }} /> : null,
          ]}
        />
      </TightStack>
    ),
  }];
  return (
    <RegisterTable kind="log" aria-label={t("connections.unmatchedEndpoints")} data={endpoints} idKey="id" columns={columns} narrowColumns={narrowColumns} />
  );
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  const computers = (assessment?.computers ?? [])
    .filter((computer) => computer.standing !== "out_of_scope")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || computerName(a).localeCompare(computerName(b), "en"));
  const { parameters } = connection;
  return (
    <RunRegion
      provider="sophos_central"
      title={t("connections.managed")}
      ruleId={RULE_ID}
      hasRun={assessment !== null}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.lastSeenWindow"), value: daysText(parameters.maxDaysSinceLastSeen) },
        {
          label: t("connections.noSerialAllowed"),
          value: parameters.maxComputersWithoutSerial === null ? t("connections.notSet") : formatInlineCount(parameters.maxComputersWithoutSerial),
        },
        { label: t("connections.excludedSerial"), value: listText(parameters.excludedSerialNumbers) },
      ]}
    >
      {assessment && (assessment.coverage === "unknown" ? (
        <Quiet>
          {assessment.rosterComplete
            ? t("connections.endpointsFailed")
            : t("connections.incomplete")}
        </Quiet>
      ) : (
        <>
          <RunFigures
            label={t("connections.protectionLatest")}
            figures={[
              { label: t("connections.covered"), value: assessment.covered, of: assessment.inScope, unit: t("connections.computerUnit"), bar: true, always: true },
              { label: t("connections.noEndpoint"), value: assessment.unmatched },
              { label: t("connections.unhealthy"), value: assessment.unhealthy },
              { label: t("connections.sensorStale"), value: assessment.stale },
            ]}
          />
          {computers.length > 0 ? <ComputersTable computers={computers} /> : <Quiet>{t("connections.noManaged")}</Quiet>}
          {assessment.unmatchedEndpoints.length > 0 && (
            <FoldedRows label={t("connections.unmatched", {
              count: assessment.unmatchedEndpoints.length, number: formatNumber(assessment.unmatchedEndpoints.length),
            })}>
              <EndpointsTable endpoints={assessment.unmatchedEndpoints} />
            </FoldedRows>
          )}
        </>
      ))}
    </RunRegion>
  );
}

export const sophosCentralScreen: ConnectorScreenDefinition<Connection> = {
  provider: "sophos_central",
  view: "sophos-central",
  path: "/api/connectors/sophos-central",
  tests: [{ ruleId: RULE_ID, titleKey: "connections.sophosRule" }],
  targetId: (connection) => connection.tenantId,
  accountFacts: (connection) => [
    { label: translate("connections.tenant"), value: connection.tenantId ? <MachineText>{connection.tenantId}</MachineText> : translate("connections.firstRun") },
    ...(connection.dataRegion ? [{ label: translate("connections.region"), value: <MachineText>{connection.dataRegion}</MachineText> }] : []),
  ],
  access: {
    grants: (connection) => connection.roles.map((item) => ({ permission: item.role, purpose: item.purpose, granted: item.granted })),
    noun: "role",
    get setupDescription() { return translate("connections.sophosSetup"); },
    get connectedDescription() { return translate("connections.sophosAccess"); },
    cautionInDescription: true,
    get refusedAdvice() { return translate("connections.sophosRefused"); },
  },
  get consequence() { return translate("connections.sophosRequired"); },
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
        ? translate("connections.coveredSummary", { number: formatInlineCount(assessment.covered), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.secretFile"); },
      get description() { return translate("connections.secretHint"); },
    },
    token_refused: {
      get title() { return translate("connections.sophosDenied"); },
      get description() { return translate("connections.sophosDeniedHint"); },
    },
    rate_limited: {
      get title() { return translate("connections.sophosLimited"); },
      get description() { return translate("connections.endpointsIncomplete"); },
    },
    token_unavailable: {
      get title() { return translate("connections.sophosOffline"); },
      get description() { return translate("connections.sophosOfflineHint"); },
    },
  },
  secretSetting: SECRET_FILE,
  parameterNames: {
    get maxDaysSinceLastSeen() { return translate("connections.lastSeenWindow"); },
    get max_days_since_last_seen() { return translate("connections.lastSeenWindow"); },
    get maxComputersWithoutSerial() { return translate("connections.noSerialAllowed"); },
    get max_computers_without_serial() { return translate("connections.noSerialAllowed"); },
    get excludedSerialNumbers() { return translate("connections.excludedSerial"); },
    get excluded_serial_numbers() { return translate("connections.excludedSerial"); },
  },
  get unsetParameterAdvice() { return translate("connections.sophosUnset"); },
  Details,
};
