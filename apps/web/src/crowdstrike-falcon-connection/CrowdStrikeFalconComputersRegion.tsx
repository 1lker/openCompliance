import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { isMissingOrIncompleteRoster } from "./CrowdStrikeFalconNotice";
import {
  SENSOR_COVERAGE_RULE_ID,
  type CrowdstrikeFalconComputerResult,
  type CrowdstrikeFalconConnection,
  type CrowdstrikeFalconRun,
  type CrowdstrikeFalconUnmatchedHost,
} from "./transport";

const PLATFORM_LABELS: Readonly<Record<CrowdstrikeFalconComputerResult["platform"], string>> = {
  macos: "macOS",
  windows: "Windows",
  linux: "Linux",
  ios: "iOS",
  ipados: "iPadOS",
  android: "Android",
  chromeos: "ChromeOS",
  other: "Other",
};

function daysText(days: number | null): string {
  if (days === null) return "Not set";
  return days === 1 ? "1 day" : `${days} days`;
}

function excludedSerialsText(serials: readonly string[] | null): string {
  if (serials === null) return "Not set";
  if (serials.length === 0) return "None";
  if (serials.length <= 2) return serials.join(", ");
  return `${serials.length} excluded`;
}

function rosterFactText(run: CrowdstrikeFalconRun | null): string {
  if (!run) return "Read on next run";
  if (run.failure !== null) return "Not read";
  if (!run.assessment.rosterSource) return "None recorded";
  return run.assessment.rosterComplete
    ? run.assessment.rosterSource
    : `${run.assessment.rosterSource} (incomplete)`;
}

function notEvaluatedReason(connection: CrowdstrikeFalconConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect CrowdStrike Falcon to compare hosts against the device roster."
      : "No run yet. Choose Run now to read hosts from CrowdStrike Falcon and compare them against the device roster.";
  }
  if (run.failure !== null) {
    return "The latest run could not read hosts from CrowdStrike Falcon, so no managed computers were evaluated.";
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return "CrowdStrike Falcon refused a required read scope, so no managed computers were evaluated.";
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return "CrowdStrike Falcon rate-limited the host listing, so no managed computers were evaluated.";
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return "The CrowdStrike Falcon host listing ended early, so no managed computers were evaluated.";
  }
  if (connection.health === "revoked") {
    return "CrowdStrike Falcon refused the API credentials, so no managed computers were evaluated.";
  }
  if (isMissingOrIncompleteRoster(connection)) {
    return run.assessment.rosterSource
      ? `The latest device roster from ${run.assessment.rosterSource} is incomplete, so no managed computers were evaluated.`
      : "No device roster is recorded for this workspace yet, so no managed computers were evaluated.";
  }
  return "The latest run did not read CrowdStrike Falcon hosts in full, so no managed computers were evaluated.";
}

function computerTitle(computer: CrowdstrikeFalconComputerResult): string {
  return computer.hostname?.trim() || computer.serialNumber?.trim() || computer.deviceId;
}

function computerSerial(computer: CrowdstrikeFalconComputerResult): string | null {
  const serial = computer.serialNumber?.trim() || null;
  if (!serial) return null;
  return serial === computerTitle(computer) ? null : serial;
}

function matchSummary(computer: CrowdstrikeFalconComputerResult): string {
  if (!computer.matchedFalconDeviceId) return "No matching host";
  if (computer.matchedBy === "serial") return "Matched by serial";
  if (computer.matchedBy === "hostname") return "Matched by hostname";
  return "Matched";
}

function ComputersTable({ computers }: { computers: readonly CrowdstrikeFalconComputerResult[] }) {
  const computerCell = (item: CrowdstrikeFalconComputerResult) => {
    const serial = computerSerial(item);
    return (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={computerTitle(item)} /></Text>
        <InlineFacts
          items={[
            PLATFORM_LABELS[item.platform],
            serial ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={serial} /></MachineText> : null,
          ]}
        />
      </TightStack>
    );
  };

  const sensorCell = (item: CrowdstrikeFalconComputerResult) => (
    <TightStack>
      <Text color={item.matchedFalconDeviceId ? undefined : "secondary"}>{matchSummary(item)}</Text>
      {item.agentVersion && (
        <MachineText type="supporting" color="secondary">
          <BreakAtSeparators value={`Sensor ${item.agentVersion}`} />
        </MachineText>
      )}
    </TightStack>
  );

  const lastSeenCell = (item: CrowdstrikeFalconComputerResult) => (
    item.lastSeen ? <DateText value={item.lastSeen} withTime /> : <Text color="secondary">Not reported</Text>
  );

  const standingCell = (item: CrowdstrikeFalconComputerResult) => (
    <LifecycleText kind="crowdstrike_falcon_computer" state={item.standing} />
  );

  const narrowColumns: TableColumn<CrowdstrikeFalconComputerResult>[] = [{
    key: "computer",
    header: "Computer",
    width: proportional(1),
    renderCell: (item) => {
      const serial = computerSerial(item);
      return (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={computerTitle(item)} /></Text>
          <InlineFacts
            items={[
              PLATFORM_LABELS[item.platform],
              serial ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={serial} /></MachineText> : null,
              matchSummary(item),
              item.lastSeen ? <>Seen <DateText value={item.lastSeen} withTime /></> : null,
            ]}
          />
          {standingCell(item)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<CrowdstrikeFalconComputerResult>[] = [
    { key: "computer", header: "Computer", width: proportional(1.4, { minWidth: 0 }), renderCell: computerCell },
    { key: "sensor", header: "Falcon sensor", width: proportional(1.1, { minWidth: 0 }), renderCell: sensorCell },
    { key: "lastSeen", header: "Last seen", width: proportional(1.1, { minWidth: 0 }), renderCell: lastSeenCell },
    { key: "standing", header: "Status", width: proportional(1.0, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="CrowdStrike Falcon managed computers"
      data={computers}
      idKey="deviceId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function UnmatchedHostsTable({ hosts }: { hosts: readonly CrowdstrikeFalconUnmatchedHost[] }) {
  const hostTitle = (host: CrowdstrikeFalconUnmatchedHost) => host.hostname?.trim() || host.deviceId;
  const hostSerial = (host: CrowdstrikeFalconUnmatchedHost) => host.serialNumber?.trim() || null;

  const narrowColumns: TableColumn<CrowdstrikeFalconUnmatchedHost>[] = [{
    key: "host",
    header: "Falcon host",
    width: proportional(1),
    renderCell: (host) => {
      const serial = hostSerial(host);
      return (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={hostTitle(host)} /></Text>
          <InlineFacts
            items={[
              host.platformName,
              serial ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={serial} /></MachineText> : null,
              host.agentVersion ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={`Sensor ${host.agentVersion}`} /></MachineText> : null,
              host.lastSeen ? <>Seen <DateText value={host.lastSeen} withTime /></> : "Last seen not reported",
            ]}
          />
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<CrowdstrikeFalconUnmatchedHost>[] = [
    {
      key: "host",
      header: "Falcon host",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (host) => {
        const serial = hostSerial(host);
        return (
          <TightStack>
            <Text weight="semibold"><BreakAtSeparators value={hostTitle(host)} /></Text>
            <InlineFacts
              items={[
                host.platformName,
                serial ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={serial} /></MachineText> : null,
              ]}
            />
          </TightStack>
        );
      },
    },
    {
      key: "agentVersion",
      header: "Sensor",
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (host) => (
        host.agentVersion
          ? <MachineText><BreakAtSeparators value={host.agentVersion} /></MachineText>
          : <Text color="secondary">Not reported</Text>
      ),
    },
    {
      key: "lastSeen",
      header: "Last seen",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (host) => (
        host.lastSeen ? <DateText value={host.lastSeen} withTime /> : <Text color="secondary">Not reported</Text>
      ),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Unmatched Falcon hosts"
      data={hosts}
      idKey="deviceId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Resolved test parameters, shared device roster coverage results for managed computers,
 * and any unmatched CrowdStrike Falcon hosts from the latest completed run.
 */
export default function CrowdStrikeFalconComputersRegion({
  connection,
}: {
  connection: CrowdstrikeFalconConnection;
}) {
  const { parameters, latestRun: run } = connection;
  const completedAssessment = run && run.failure === null && hasCompleteCollection(run.assessment)
    ? run.assessment
    : null;
  const computers = completedAssessment
    ? completedAssessment.computers.filter((item) => item.standing !== "out_of_scope")
    : [];
  const unmatchedHosts = completedAssessment ? completedAssessment.unmatchedHosts : [];

  return (
    <Region
      title="Managed computers"
      description="Managed computers from the workspace's latest device roster, joined against CrowdStrike Falcon hosts by serial number first, then exact hostname."
      actions={<Link href={testHref(SENSOR_COVERAGE_RULE_ID)} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Sensor coverage parameters">
        <MetadataListItem label="Device roster">{rosterFactText(run)}</MetadataListItem>
        <MetadataListItem label="Last-seen window">{daysText(parameters.maxDaysSinceLastSeen)}</MetadataListItem>
        <MetadataListItem label="Without serial allowed">
          {parameters.maxComputersWithoutSerial === null ? "Not set" : String(parameters.maxComputersWithoutSerial)}
        </MetadataListItem>
        <MetadataListItem label="Excluded serials">
          <BreakAtSeparators value={excludedSerialsText(parameters.excludedSerialNumbers)} />
        </MetadataListItem>
        {completedAssessment && (
          <MetadataListItem label="Covered">{`${completedAssessment.covered} of ${completedAssessment.inScope}`}</MetadataListItem>
        )}
      </Facts>

      {!completedAssessment ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : computers.length > 0 ? (
        <ComputersTable computers={computers} />
      ) : (
        <Text color="secondary">No managed computers in scope in the latest run.</Text>
      )}

      {unmatchedHosts.length > 0 && (
        <Region
          level={3}
          title="Unmatched Falcon hosts"
          meta={unmatchedHosts.length === 1 ? "1 host" : `${unmatchedHosts.length} hosts`}
          description="CrowdStrike Falcon hosts that did not match an in-scope managed computer on the latest device roster."
        >
          <UnmatchedHostsTable hosts={unmatchedHosts} />
        </Region>
      )}
    </Region>
  );
}
