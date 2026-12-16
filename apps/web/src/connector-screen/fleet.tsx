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
  return host.name?.trim() || host.serialNumber?.trim() || `Host ${host.hostId}`;
}

const ORDER: Record<Host["standing"], number> = {
  not_encrypted: 0, not_reported: 1, stale: 2, platform_unknown: 3, not_decided: 4, encrypted: 5, superseded: 6, out_of_scope: 7,
};

function HostsTable({ hosts }: { hosts: readonly Host[] }) {
  const system = (host: Host) => [host.platform, host.osVersion].filter(Boolean).join(" · ") || null;
  const seen = (host: Host) => (host.lastSeen ? <DateText value={host.lastSeen} withTime /> : <Quiet>Never</Quiet>);
  const standing = (host: Host) => <LifecycleText kind="fleet_disk_encryption" state={host.standing} />;
  const columns: TableColumn<Host>[] = [
    {
      key: "hostId", header: "Computer", width: proportional(1.5, { minWidth: 0 }),
      renderCell: (host) => <NamedCell name={hostName(host)} id={host.name ? host.serialNumber : null} />,
    },
    { key: "teamName", header: "Team", width: proportional(0.9, { minWidth: 0 }), renderCell: (host) => host.teamName ?? <Quiet>No team</Quiet> },
    { key: "osVersion", header: "System", width: proportional(1.1, { minWidth: 0 }), renderCell: (host) => system(host) ?? <Quiet>Not reported</Quiet> },
    { key: "lastSeen", header: "Last seen", width: proportional(1.1, { minWidth: 0 }), renderCell: seen },
    { key: "standing", header: "Disk encryption", width: proportional(1.2, { minWidth: 0 }), renderCell: standing },
  ];
  const narrowColumns: TableColumn<Host>[] = [{
    key: "hostId", header: "Computer", width: proportional(1),
    renderCell: (host) => (
      <TightStack>
        <Text weight="semibold">{hostName(host)}</Text>
        <InlineFacts
          items={[
            host.name && host.serialNumber ? <MachineText type="supporting" color="secondary">{host.serialNumber}</MachineText> : null,
            host.teamName,
            system(host),
            host.lastSeen ? <>Seen <DateText value={host.lastSeen} withTime /></> : "Never seen",
          ]}
        />
        {standing(host)}
      </TightStack>
    ),
  }];
  return (
    <RegisterTable kind="log" aria-label="Fleet computers" data={hosts} idKey="hostId" columns={columns} narrowColumns={narrowColumns} />
  );
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const assessment = run?.assessment ?? null;
  const hosts = (assessment?.hosts ?? [])
    .filter((host) => host.standing !== "out_of_scope" && host.standing !== "superseded")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || hostName(a).localeCompare(hostName(b), "en"));
  const unread = assessment !== null && assessment.coverage === "unknown";
  return (
    <RunRegion
      provider="fleet"
      title="Computers"
      ruleId={RULE_ID}
      hasRun={assessment !== null}
      disconnected={connection.disconnected}
      parameters={[
        { label: "Last seen window", value: daysText(connection.parameters.maxDaysSinceLastSeen) },
        { label: "Excluded platforms", value: listText(connection.parameters.excludedPlatforms) },
      ]}
    >
      {assessment && (unread ? (
        <Quiet>{assessment.reason.trim() || "Computers could not be read in the latest run."}</Quiet>
      ) : (
        <>
          <RunFigures
            label="Disk encryption in the latest run"
            figures={[
              { label: "Encrypted", value: assessment.encrypted, of: assessment.inScope, unit: "computers", bar: true, always: true },
              { label: "Not encrypted", value: assessment.notEncrypted },
              { label: "Undecided", value: assessment.undecided },
            ]}
          />
          {hosts.length > 0 ? <HostsTable hosts={hosts} /> : <Quiet>No computers in scope in the latest run.</Quiet>}
        </>
      ))}
    </RunRegion>
  );
}

export const fleetScreen: ConnectorScreenDefinition<Connection> = {
  provider: "fleet",
  view: "fleet",
  path: "/api/connectors/fleet",
  tests: [{ ruleId: RULE_ID, title: "Disk encryption enabled on computers in Fleet" }],
  targetId: (connection) => connection.apiHost,
  accountFacts: (connection) => [
    { label: "Server", value: connection.apiHost ? <MachineText>{connection.apiHost}</MachineText> : "Not available" },
    { label: "Team", value: connection.teamId === null ? "Every team" : `Team ${connection.teamId}` },
  ],
  access: {
    grants: (connection) => connection.permissions,
    noun: ["permission", "permissions"],
    setupDescription:
      "Create a dedicated API-only user with the Observer role, globally or on the one team this connection reads. Its token only reads hosts; never grant a role that can write or read disk encryption keys.",
    connectedDescription:
      "What the API-only user's token must be allowed to read, and whether the latest run was allowed under each one.",
    refusedAdvice:
      "The disk encryption test records insufficient evidence until the API-only user holds the Observer role on the hosts this connection reads.",
  },
  consequence:
    "Disk encryption checks and the shared Fleet device roster cannot run until an administrator connects a Fleet server with a read-only API token.",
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
        ? `${assessment.encrypted} of ${assessment.inScope} encrypted`
        : null,
    };
  },
  failures: {
    secret_unreadable: {
      title: "The API token file could not be read",
      description: "Nothing was read. Check that the token file on the server is a readable regular file holding the API-only user's token, then run again.",
    },
    token_refused: {
      title: "Fleet refused the API token",
      description: "Nothing was read. The API-only user may have been removed or its token reset: create a new token, update the token file, then run again.",
    },
    unavailable: {
      title: "Fleet could not be reached",
      description: "Nothing was read. Confirm the Fleet server address is reachable from this server, then run again.",
    },
  },
  secretSetting: TOKEN_FILE,
  parameterNames: {
    maxDaysSinceLastSeen: "Last seen window",
    max_days_since_last_seen: "Last seen window",
    excludedPlatforms: "Excluded platforms",
    excluded_platforms: "Excluded platforms",
  },
  unsetParameterAdvice: "Computers stay undecided and the test records insufficient evidence until it is set.",
  Details,
};
