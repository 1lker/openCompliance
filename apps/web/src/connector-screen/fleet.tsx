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

type Connection = components["schemas"]["FleetConnection"];
type Host = components["schemas"]["FleetHostResult"];

const RULE_ID = "fleet.disk-encryption-enabled";
const TOKEN_FILE = "OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE";

function hostName(host: Host): string {
  return host.name?.trim() || host.serialNumber?.trim() || translate("connections.hostId", { id: host.hostId });
}

const ORDER: Record<Host["standing"], number> = {
  not_encrypted: 0, not_reported: 1, stale: 2, platform_unknown: 3, not_decided: 4, encrypted: 5, superseded: 6, out_of_scope: 7,
};

function HostsTable({ hosts }: { hosts: readonly Host[] }) {
  const { t } = useTranslation("workspace-admin");
  const system = (host: Host) => [host.platform, host.osVersion].filter(Boolean).join(" · ") || null;
  const seen = (host: Host) => (host.lastSeen ? <DateText value={host.lastSeen} withTime /> : <Quiet>{t("connections.never")}</Quiet>);
  const standing = (host: Host) => <LifecycleText kind="fleet_disk_encryption" state={host.standing} />;
  const columns: TableColumn<Host>[] = [
    {
      key: "hostId", header: t("connections.computer"), width: proportional(1.5, { minWidth: 0 }),
      renderCell: (host) => <NamedCell name={hostName(host)} id={host.name ? host.serialNumber : null} />,
    },
    { key: "teamName", header: t("connections.team"), width: proportional(0.9, { minWidth: 0 }), renderCell: (host) => host.teamName ?? <Quiet>{t("connections.noTeam")}</Quiet> },
    { key: "osVersion", header: t("connections.system"), width: proportional(1.1, { minWidth: 0 }), renderCell: (host) => system(host) ?? <Quiet>{t("connections.notReported")}</Quiet> },
    { key: "lastSeen", header: t("connections.lastSeen"), width: proportional(1.1, { minWidth: 0 }), renderCell: seen },
    { key: "standing", header: t("connections.encryption"), width: proportional(1.2, { minWidth: 0 }), renderCell: standing },
  ];
  const narrowColumns: TableColumn<Host>[] = [{
    key: "hostId", header: t("connections.computer"), width: proportional(1),
    renderCell: (host) => (
      <TightStack>
        <Text weight="semibold">{hostName(host)}</Text>
        <InlineFacts
          items={[
            host.name && host.serialNumber ? <MachineText type="supporting" color="secondary">{host.serialNumber}</MachineText> : null,
            host.teamName,
            system(host),
            host.lastSeen ? <Trans ns="workspace-admin" i18nKey="connections.seenDate" components={{ date: <DateText value={host.lastSeen} withTime /> }} /> : t("connections.neverSeen"),
          ]}
        />
        {standing(host)}
      </TightStack>
    ),
  }];
  return (
    <RegisterTable kind="log" aria-label={t("connections.fleetComputers")} data={hosts} idKey="hostId" columns={columns} narrowColumns={narrowColumns} />
  );
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const { t } = useTranslation("workspace-admin");
  const assessment = run?.assessment ?? null;
  const hosts = (assessment?.hosts ?? [])
    .filter((host) => host.standing !== "out_of_scope" && host.standing !== "superseded")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || hostName(a).localeCompare(hostName(b), "en"));
  const unread = assessment !== null && assessment.coverage === "unknown";
  return (
    <RunRegion
      provider="fleet"
      title={t("connections.computers")}
      ruleId={RULE_ID}
      hasRun={assessment !== null}
      disconnected={connection.disconnected}
      parameters={[
        { label: t("connections.window"), value: daysText(connection.parameters.maxDaysSinceLastSeen) },
        { label: t("connections.excluded"), value: listText(connection.parameters.excludedPlatforms) },
      ]}
    >
      {assessment && (unread ? (
        <Quiet>{assessment.reason.trim() || t("connections.computersFailed")}</Quiet>
      ) : (
        <>
          <RunFigures
            label={t("connections.encryptionLatest")}
            figures={[
              { label: t("connections.encrypted"), value: assessment.encrypted, of: assessment.inScope, unit: t("connections.computerUnit"), bar: true, always: true },
              { label: t("connections.notEncrypted"), value: assessment.notEncrypted },
              { label: t("connections.undecided"), value: assessment.undecided },
            ]}
          />
          {hosts.length > 0 ? <HostsTable hosts={hosts} /> : <Quiet>{t("connections.noComputers")}</Quiet>}
        </>
      ))}
    </RunRegion>
  );
}

export const fleetScreen: ConnectorScreenDefinition<Connection> = {
  provider: "fleet",
  view: "fleet",
  path: "/api/connectors/fleet",
  tests: [{ ruleId: RULE_ID, get title() { return translate("connections.fleetRule"); } }],
  targetId: (connection) => connection.apiHost,
  accountFacts: (connection) => [
    { label: translate("connections.server"), value: connection.apiHost ? <MachineText>{connection.apiHost}</MachineText> : translate("connections.unavailable") },
    { label: translate("connections.team"), value: connection.teamId === null ? translate("connections.everyTeam") : translate("connections.teamId", { id: connection.teamId }) },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.fleetSetup"); },
    get connectedDescription() { return translate("connections.fleetAccess"); },
    get refusedAdvice() { return translate("connections.fleetRefused"); },
  },
  get consequence() { return translate("connections.fleetRequired"); },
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
        ? translate("connections.encryptedSummary", { number: formatInlineCount(assessment.encrypted), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: {
    secret_unreadable: {
      get title() { return translate("connections.tokenUnreadable"); },
      get description() { return translate("connections.tokenHint"); },
    },
    token_refused: {
      get title() { return translate("connections.fleetDenied"); },
      get description() { return translate("connections.fleetDeniedHint"); },
    },
    unavailable: {
      get title() { return translate("connections.fleetOffline"); },
      get description() { return translate("connections.fleetOfflineHint"); },
    },
  },
  secretSetting: TOKEN_FILE,
  parameterNames: {
    get maxDaysSinceLastSeen() { return translate("connections.window"); },
    get max_days_since_last_seen() { return translate("connections.window"); },
    get excludedPlatforms() { return translate("connections.excluded"); },
    get excluded_platforms() { return translate("connections.excluded"); },
  },
  get unsetParameterAdvice() { return translate("connections.fleetUnset"); },
  Details,
};
