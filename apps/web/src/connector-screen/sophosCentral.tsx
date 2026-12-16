import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { components } from "../generated/schema";
import { DateText } from "../ui/DateText";
import { FoldedRows, InlineFacts, MachineText, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { ConnectorScreenDefinition } from "./definition";
import { daysText, listText, NamedCell, plural, Quiet, RunFigures, RunRegion } from "./parts";

type Connection = components["schemas"]["SophosCentralConnection"];
type Computer = components["schemas"]["SophosCentralComputerResult"];
type Endpoint = components["schemas"]["SophosCentralUnmatchedEndpoint"];

const RULE_ID = "sophos-central-sensor-coverage";
const SECRET_FILE = "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE";

const PLATFORMS: Record<Computer["platform"], string> = {
  macos: "macOS", windows: "Windows", linux: "Linux", ios: "iOS", ipados: "iPadOS", android: "Android",
  chromeos: "ChromeOS", other: "Other",
};

const ORDER: Record<Computer["standing"], number> = {
  unmatched: 0, unhealthy: 1, stale: 2, ambiguous: 3, health_unknown: 4, last_seen_unknown: 5, no_match_key: 6,
  platform_unknown: 7, not_decided: 8, covered: 9, excluded: 10, out_of_scope: 11,
};

function computerName(computer: Computer): string {
  return computer.hostname?.trim() || computer.serialNumber?.trim() || computer.deviceId;
}

function ComputersTable({ computers }: { computers: readonly Computer[] }) {
  const matched = (computer: Computer) => (
    computer.matchedBy === "serial" ? "Serial number" : computer.matchedBy === "hostname" ? "Hostname" : null
  );
  const seen = (computer: Computer) => (computer.lastSeenAt ? <DateText value={computer.lastSeenAt} withTime /> : null);
  const standing = (computer: Computer) => <LifecycleText kind="sophos_central_computer" state={computer.standing} />;
  const columns: TableColumn<Computer>[] = [
    {
      key: "deviceId", header: "Computer", width: proportional(1.5, { minWidth: 0 }),
      renderCell: (computer) => <NamedCell name={computerName(computer)} id={computer.hostname ? computer.serialNumber : null} />,
    },
    { key: "platform", header: "Platform", width: proportional(0.8, { minWidth: 0 }), renderCell: (computer) => PLATFORMS[computer.platform] },
    { key: "matchedBy", header: "Matched by", width: proportional(0.9, { minWidth: 0 }), renderCell: (computer) => matched(computer) ?? <Quiet>No match</Quiet> },
    { key: "lastSeenAt", header: "Sensor last seen", width: proportional(1.1, { minWidth: 0 }), renderCell: (computer) => seen(computer) ?? <Quiet>Not reported</Quiet> },
    { key: "standing", header: "Protection", width: proportional(1.2, { minWidth: 0 }), renderCell: standing },
  ];
  const narrowColumns: TableColumn<Computer>[] = [{
    key: "deviceId", header: "Computer", width: proportional(1),
    renderCell: (computer) => (
      <TightStack>
        <Text weight="semibold">{computerName(computer)}</Text>
        <InlineFacts
          items={[
            computer.hostname && computer.serialNumber
              ? <MachineText type="supporting" color="secondary">{computer.serialNumber}</MachineText> : null,
            PLATFORMS[computer.platform],
            computer.lastSeenAt ? <>Sensor seen <DateText value={computer.lastSeenAt} withTime /></> : null,
          ]}
        />
        {standing(computer)}
      </TightStack>
    ),
  }];
  return (
    <RegisterTable kind="log" aria-label="Managed computers in Sophos Central" data={computers} idKey="deviceId" columns={columns} narrowColumns={narrowColumns} />
  );
}

function EndpointsTable({ endpoints }: { endpoints: readonly Endpoint[] }) {
  const columns: TableColumn<Endpoint>[] = [
    {
      key: "id", header: "Endpoint", width: proportional(1.5, { minWidth: 0 }),
      renderCell: (endpoint) => <NamedCell name={endpoint.hostname?.trim() || endpoint.id} id={endpoint.serialNumber} />,
    },
    { key: "osPlatform", header: "Platform", width: proportional(0.8, { minWidth: 0 }), renderCell: (endpoint) => endpoint.osPlatform ?? <Quiet>Not reported</Quiet> },
    {
      key: "lastSeenAt", header: "Last seen", width: proportional(1.1, { minWidth: 0 }),
      renderCell: (endpoint) => (endpoint.lastSeenAt ? <DateText value={endpoint.lastSeenAt} withTime /> : <Quiet>Not reported</Quiet>),
    },
  ];
  const narrowColumns: TableColumn<Endpoint>[] = [{
    key: "id", header: "Endpoint", width: proportional(1),
    renderCell: (endpoint) => (
      <TightStack>
        <Text weight="semibold">{endpoint.hostname?.trim() || endpoint.id}</Text>
        <InlineFacts
          items={[
            endpoint.osPlatform,
            endpoint.lastSeenAt ? <>Seen <DateText value={endpoint.lastSeenAt} withTime /></> : null,
          ]}
        />
      </TightStack>
    ),
  }];
  return (
    <RegisterTable kind="log" aria-label="Sophos Central endpoints on no managed computer" data={endpoints} idKey="id" columns={columns} narrowColumns={narrowColumns} />
  );
}

function Details({ connection, run }: { connection: Connection; run: NonNullable<Connection["latestRun"]> | null }) {
  const assessment = run?.assessment ?? null;
  const computers = (assessment?.computers ?? [])
    .filter((computer) => computer.standing !== "out_of_scope")
    .sort((a, b) => ORDER[a.standing] - ORDER[b.standing] || computerName(a).localeCompare(computerName(b), "en"));
  const { parameters } = connection;
  return (
    <RunRegion
      provider="sophos_central"
      title="Managed computers"
      ruleId={RULE_ID}
      hasRun={assessment !== null}
      disconnected={connection.disconnected}
      parameters={[
        { label: "Last-seen window", value: daysText(parameters.maxDaysSinceLastSeen) },
        {
          label: "Computers without a serial number allowed",
          value: parameters.maxComputersWithoutSerial === null ? "Not set" : String(parameters.maxComputersWithoutSerial),
        },
        { label: "Excluded serial numbers", value: listText(parameters.excludedSerialNumbers) },
      ]}
    >
      {assessment && (assessment.coverage === "unknown" ? (
        <Quiet>
          {assessment.rosterComplete
            ? "Sophos Central endpoints could not be read in the latest run."
            : "The managed device roster is incomplete, so no computer could be matched. Connect a device connector and run it first."}
        </Quiet>
      ) : (
        <>
          <RunFigures
            label="Endpoint protection in the latest run"
            figures={[
              { label: "Covered", value: assessment.covered, of: assessment.inScope, unit: "computers", bar: true, always: true },
              { label: "No endpoint", value: assessment.unmatched },
              { label: "Unhealthy", value: assessment.unhealthy },
              { label: "Sensor stale", value: assessment.stale },
            ]}
          />
          {computers.length > 0 ? <ComputersTable computers={computers} /> : <Quiet>No managed computers in scope in the latest run.</Quiet>}
          {assessment.unmatchedEndpoints.length > 0 && (
            <FoldedRows label={`${plural(assessment.unmatchedEndpoints.length, "Sophos Central endpoint", "Sophos Central endpoints")} on no managed computer`}>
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
  tests: [{ ruleId: RULE_ID, title: "Sophos Central endpoint protection coverage of managed computers" }],
  targetId: (connection) => connection.tenantId,
  accountFacts: (connection) => [
    { label: "Tenant", value: connection.tenantId ? <MachineText>{connection.tenantId}</MachineText> : "Read on the first run" },
    ...(connection.dataRegion ? [{ label: "Data region", value: <MachineText>{connection.dataRegion}</MachineText> }] : []),
  ],
  access: {
    grants: (connection) => connection.roles.map((item) => ({ permission: item.role, purpose: item.purpose, granted: item.granted })),
    noun: ["role", "roles"],
    setupDescription:
      "Create API credentials with the Service Principal Read-Only role. Never grant Service Principal Admin or Super Admin. Sophos Central removes expired credentials without notice, so rotate them before they expire.",
    connectedDescription:
      "The role the API credentials need, and whether the latest run was allowed under it. Sophos Central removes expired credentials without notice, so rotate them before they expire.",
    refusedAdvice:
      "The coverage test records insufficient evidence until the API credentials hold the Service Principal Read-Only role.",
  },
  consequence:
    "Endpoint protection coverage of managed computers cannot be checked until an administrator connects a Sophos Central tenant with read-only API credentials.",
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
        ? `${assessment.covered} of ${assessment.inScope} covered`
        : null,
    };
  },
  failures: {
    secret_unreadable: {
      title: "The client secret file could not be read",
      description: "Nothing was read. Check that the client secret file on the server is a readable regular file, then run again.",
    },
    token_refused: {
      title: "Sophos Central refused the API credentials",
      description: "Nothing was read. The credentials may have expired or been removed: create new read-only credentials, update the client ID and secret, then run again.",
    },
    rate_limited: {
      title: "Sophos Central limited the requests",
      description: "The run stopped before every endpoint was read. Run again later.",
    },
    token_unavailable: {
      title: "Sophos Central could not be reached",
      description: "Nothing was read. Confirm this server can reach id.sophos.com and api.central.sophos.com, then run again.",
    },
  },
  secretSetting: SECRET_FILE,
  parameterNames: {
    maxDaysSinceLastSeen: "Last-seen window",
    max_days_since_last_seen: "Last-seen window",
    maxComputersWithoutSerial: "Computers without a serial number allowed",
    max_computers_without_serial: "Computers without a serial number allowed",
    excludedSerialNumbers: "Excluded serial numbers",
    excluded_serial_numbers: "Excluded serial numbers",
  },
  unsetParameterAdvice: "Managed computers stay undecided and the test records insufficient evidence until it is set.",
  Details,
};
