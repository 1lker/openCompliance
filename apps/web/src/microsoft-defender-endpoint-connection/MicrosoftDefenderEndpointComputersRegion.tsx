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
import { truncateMiddle } from "../ui/truncate";
import {
  computerDisplayName,
  formatExcludedDeviceNames,
  formatLastSeenWindow,
  isMissingOrIncompleteRoster,
  isNoMachinesInRetention,
  MATCHED_BY_LABELS,
  PLATFORM_LABELS,
  SENSOR_COVERAGE_RULE_ID,
} from "./defenderMeta";
import type {
  MicrosoftDefenderEndpointComputerResult,
  MicrosoftDefenderEndpointConnection,
  MicrosoftDefenderEndpointUnmatchedMachine,
} from "./transport";

function computerCell(item: MicrosoftDefenderEndpointComputerResult) {
  const named = item.name?.trim() || item.serialNumber?.trim() || null;
  const serial = item.name?.trim() && item.serialNumber?.trim() && item.serialNumber.trim() !== item.name.trim()
    ? (
      <MachineText as="span" type="supporting" color="secondary">
        <BreakAtSeparators value={item.serialNumber.trim()} />
      </MachineText>
    )
    : null;
  const entraId = !serial && item.entraDeviceId?.trim() && item.entraDeviceId.trim() !== named
    ? (
      <MachineText as="span" type="supporting" color="secondary" title={item.entraDeviceId.trim()}>
        {truncateMiddle(item.entraDeviceId.trim())}
      </MachineText>
    )
    : null;
  return (
    <TightStack>
      {named
        ? <Text weight="semibold"><BreakAtSeparators value={named} /></Text>
        : <MachineText title={item.deviceId}>{truncateMiddle(item.deviceId)}</MachineText>}
      <InlineFacts items={[PLATFORM_LABELS[item.platform], serial ?? entraId]} />
    </TightStack>
  );
}

function defenderMachineCell(item: MicrosoftDefenderEndpointComputerResult) {
  if (!item.matchedMachineId) {
    return <Text color="secondary">No match</Text>;
  }
  const matchedBy = item.matchedBy ? MATCHED_BY_LABELS[item.matchedBy] : null;
  const onboarding = item.onboardingStatus?.trim() || null;
  return (
    <TightStack>
      <MachineText title={item.matchedMachineId}>{truncateMiddle(item.matchedMachineId)}</MachineText>
      <InlineFacts items={[matchedBy, onboarding]} />
    </TightStack>
  );
}

function lastSeenCell(lastSeen: string | null) {
  return lastSeen ? <DateText value={lastSeen} withTime /> : <Text color="secondary">Never</Text>;
}

function ManagedComputersTable({ computers }: { computers: readonly MicrosoftDefenderEndpointComputerResult[] }) {
  const standing = (item: MicrosoftDefenderEndpointComputerResult) => (
    <LifecycleText kind="microsoft_defender_endpoint_computer" state={item.standing} />
  );

  const narrowColumns: TableColumn<MicrosoftDefenderEndpointComputerResult>[] = [{
    key: "computer",
    header: "Computer",
    width: proportional(1),
    renderCell: (item) => {
      const matchSummary = item.matchedBy
        ? MATCHED_BY_LABELS[item.matchedBy]
        : item.matchedMachineId
          ? "Matched Defender machine"
          : "No Defender match";
      return (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={computerDisplayName(item)} /></Text>
          <InlineFacts
            items={[
              PLATFORM_LABELS[item.platform],
              matchSummary,
              item.lastSeen ? <>Last seen <DateText value={item.lastSeen} withTime /></> : "Never seen",
            ]}
          />
          {standing(item)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<MicrosoftDefenderEndpointComputerResult>[] = [
    { key: "computer", header: "Computer", width: proportional(1.4, { minWidth: 0 }), renderCell: computerCell },
    {
      key: "machine",
      header: "Defender machine",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: defenderMachineCell,
    },
    {
      key: "lastSeen",
      header: "Last seen",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => lastSeenCell(item.lastSeen),
    },
    { key: "standing", header: "Standing", width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Managed computers"
      data={computers}
      idKey="deviceId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function UnmatchedMachinesTable({ machines }: { machines: readonly MicrosoftDefenderEndpointUnmatchedMachine[] }) {
  const onboardingSummary = (item: MicrosoftDefenderEndpointUnmatchedMachine) => {
    const status = item.onboardingStatus?.trim() || "Unknown";
    const health = item.healthStatus?.trim();
    return (
      <TightStack>
        <Text>{status}</Text>
        {health && <Text type="supporting" color="secondary">{health}</Text>}
      </TightStack>
    );
  };

  const narrowColumns: TableColumn<MicrosoftDefenderEndpointUnmatchedMachine>[] = [{
    key: "machine",
    header: "Machine",
    width: proportional(1),
    renderCell: (item) => {
      const dnsName = item.computerDnsName?.trim() || null;
      return (
        <TightStack>
          {dnsName
            ? <Text weight="semibold"><BreakAtSeparators value={dnsName} /></Text>
            : <MachineText title={item.machineId}>{truncateMiddle(item.machineId)}</MachineText>}
          <InlineFacts
            items={[
              item.osPlatform?.trim() || "Platform not reported",
              item.onboardingStatus?.trim() || "Unknown onboarding",
              item.lastSeen ? <>Last seen <DateText value={item.lastSeen} withTime /></> : "Never seen",
            ]}
          />
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<MicrosoftDefenderEndpointUnmatchedMachine>[] = [
    {
      key: "machine",
      header: "Machine",
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (item) => {
        const dnsName = item.computerDnsName?.trim() || null;
        return (
          <TightStack>
            {dnsName
              ? <Text weight="semibold"><BreakAtSeparators value={dnsName} /></Text>
              : <MachineText title={item.machineId}>{truncateMiddle(item.machineId)}</MachineText>}
            <InlineFacts
              items={[
                item.osPlatform?.trim() || "Platform not reported",
                item.aadDeviceId
                  ? (
                    <MachineText as="span" type="supporting" color="secondary" title={item.aadDeviceId}>
                      {truncateMiddle(item.aadDeviceId)}
                    </MachineText>
                  )
                  : null,
              ]}
            />
          </TightStack>
        );
      },
    },
    {
      key: "onboarding",
      header: "Onboarding",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: onboardingSummary,
    },
    {
      key: "lastSeen",
      header: "Last seen",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => lastSeenCell(item.lastSeen),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Unmatched Defender machines"
      data={machines}
      idKey="machineId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Resolved sensor-coverage settings and the managed computers joined from the workspace's
 * shared device roster (matched by Entra device ID first, then exact hostname).
 */
export default function MicrosoftDefenderEndpointComputersRegion({
  connection,
  runLabel,
}: {
  connection: MicrosoftDefenderEndpointConnection;
  runLabel: string;
}) {
  const { settings, latestRun: run, disconnected } = connection;
  const completedAssessment = run && run.failure === null && hasCompleteCollection(run.assessment)
    ? run.assessment
    : null;
  const inScopeComputers = completedAssessment
    ? completedAssessment.computers.filter((computer) => computer.standing !== "out_of_scope")
    : [];
  const unmatchedMachines = completedAssessment ? completedAssessment.unmatchedMachines : [];
  const excludedText = formatExcludedDeviceNames(settings.excludedDeviceNames);

  const regionMeta = completedAssessment?.rosterAsOf ? (
    <>Roster <DateText value={completedAssessment.rosterAsOf} withTime /></>
  ) : undefined;

  return (
    <Region
      title="Managed computers"
      meta={regionMeta}
      description="Managed computers from the workspace's shared device roster matched against Microsoft Defender for Endpoint machines by Entra device ID or exact hostname."
      actions={<Link href={testHref(SENSOR_COVERAGE_RULE_ID)} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Sensor coverage settings">
        <MetadataListItem label="Last-seen window">
          {formatLastSeenWindow(settings.maxDaysSinceLastSeen)}
        </MetadataListItem>
        <MetadataListItem label="Excluded device names">
          <BreakAtSeparators value={excludedText} />
        </MetadataListItem>
        {completedAssessment && (
          <MetadataListItem label="Onboarded">
            {`${completedAssessment.onboarded} of ${completedAssessment.inScope}`}
          </MetadataListItem>
        )}
      </Facts>

      {!run ? (
        <Text color="secondary">
          {disconnected
            ? "No run yet. Reconnect Microsoft Defender for Endpoint to evaluate managed computers."
            : `No run yet. Choose ${runLabel} to match the workspace's device roster against Microsoft Defender for Endpoint machines.`}
        </Text>
      ) : run.failure !== null ? (
        <Text color="secondary">
          The latest run could not read machines from Microsoft Defender for Endpoint.
        </Text>
      ) : !completedAssessment ? (
        <Text color="secondary">
          {isMissingOrIncompleteRoster(connection)
            ? run.assessment.rosterSource
              ? `The latest device roster from ${run.assessment.rosterSource} is incomplete, so no computers were evaluated.`
              : "No device roster is recorded for this workspace yet, so no computers were evaluated."
            : isNoMachinesInRetention(connection)
              ? "Microsoft Defender for Endpoint returned no machines in the tenant's retention period (HTTP 404)."
              : "The latest run did not read Microsoft Defender for Endpoint in full, so no computers were evaluated."}
        </Text>
      ) : inScopeComputers.length === 0 ? (
        <Text color="secondary">No managed computers from the device roster were in scope in the latest run.</Text>
      ) : (
        <ManagedComputersTable computers={inScopeComputers} />
      )}

      {unmatchedMachines.length > 0 && (
        <Region
          level={3}
          title="Unmatched Defender machines"
          meta={unmatchedMachines.length === 1 ? "1 machine" : `${unmatchedMachines.length} machines`}
          description="Defender machines returned for this tenant that did not uniquely match a managed computer on the device roster."
        >
          <UnmatchedMachinesTable machines={unmatchedMachines} />
        </Region>
      )}
    </Region>
  );
}
