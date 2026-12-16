import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { isHostsScopeDenied, isMissingOrIncompleteRoster } from "./CrowdStrikeFalconNotice";
import {
  SENSOR_COVERAGE_RULE_ID,
  type CrowdstrikeFalconComputerResult,
  type CrowdstrikeFalconConnection,
  type CrowdstrikeFalconRun,
  type CrowdstrikeFalconUnmatchedHost,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

const PLATFORM_LABELS: Readonly<Record<CrowdstrikeFalconComputerResult["platform"], string>> = {
  macos: "macOS",
  windows: "Windows",
  linux: "Linux",
  ios: "iOS",
  ipados: "iPadOS",
  android: "Android",
  chromeos: "ChromeOS",
  get other() { return connectorText("providers.crowdstrikeFalcon.other"); },
};

function daysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2Count", { count: days, amount: connectorCount(days) });
}

function excludedSerialsText(serials: readonly string[] | null): string {
  if (serials === null) return connectorText("providers.common.notSet");
  if (serials.length === 0) return connectorText("providers.common.none");
  if (serials.length <= 2) return serials.join(", ");
  return connectorText("providers.common.excluded2", { v0: serials.length });
}

function rosterFactText(run: CrowdstrikeFalconRun | null): string {
  if (!run) return connectorText("providers.crowdstrikeFalcon.readOnNextRun");
  if (run.failure !== null) return connectorText("providers.common.notRead2");
  if (!run.assessment.rosterSource) return connectorText("providers.common.noneRecorded");
  return run.assessment.rosterComplete
    ? run.assessment.rosterSource
    : connectorText("providers.crowdstrikeFalcon.incomplete", { v0: run.assessment.rosterSource });
}

function notEvaluatedReason(connection: CrowdstrikeFalconConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.crowdstrikeFalcon.noRunYetReconnectCrowdStrikeFalconToCompare")
      : connectorText("providers.crowdstrikeFalcon.noRunYetChooseRunNowToRead");
  }
  if (run.failure !== null) {
    return connectorText("providers.crowdstrikeFalcon.theLatestRunCouldNotReadHostsFrom");
  }
  if (isHostsScopeDenied(connection) || run.assessment.coverageReasons.includes("missing_permission")) {
    return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconRefusedARequiredReadScopeSo");
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconRateLimitedTheHostListingSo");
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return connectorText("providers.crowdstrikeFalcon.theCrowdStrikeFalconHostListingEndedEarlySo");
  }
  if (connection.health === "revoked") {
    return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconRefusedTheAPICredentialsSoNo");
  }
  if (isMissingOrIncompleteRoster(connection)) {
    return run.assessment.rosterSource
      ? connectorText("providers.crowdstrikeFalcon.theLatestDeviceRosterFromIsIncompleteSo", { v0: run.assessment.rosterSource })
      : connectorText("providers.crowdstrikeFalcon.noDeviceRosterIsRecordedForThisWorkspace");
  }
  return connectorText("providers.crowdstrikeFalcon.theLatestRunDidNotReadCrowdStrikeFalcon");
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
  if (!computer.matchedFalconDeviceId) return connectorText("providers.crowdstrikeFalcon.noMatchingHost");
  if (computer.matchedBy === "serial") return connectorText("providers.crowdstrikeFalcon.matchedBySerial");
  if (computer.matchedBy === "hostname") return connectorText("providers.crowdstrikeFalcon.matchedByHostname");
  return connectorText("providers.crowdstrikeFalcon.matched");
}

function ComputersTable({ computers }: { computers: readonly CrowdstrikeFalconComputerResult[] }) {
  const { t } = useTranslation("evidence-connectors");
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
          <BreakAtSeparators value={t("providers.crowdstrikeFalcon.sensor", { v0: item.agentVersion })} />
        </MachineText>
      )}
    </TightStack>
  );

  const lastSeenCell = (item: CrowdstrikeFalconComputerResult) => (
    item.lastSeen ? <DateText value={item.lastSeen} withTime /> : <Text color="secondary">{t("providers.common.notReported")}</Text>
  );

  const standingCell = (item: CrowdstrikeFalconComputerResult) => (
    <LifecycleText kind="crowdstrike_falcon_computer" state={item.standing} />
  );

  const narrowColumns: TableColumn<CrowdstrikeFalconComputerResult>[] = [{
    key: "computer",
    header: t("providers.crowdstrikeFalcon.computer"),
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
              item.lastSeen ? <>{t("providers.crowdstrikeFalcon.seen")} <DateText value={item.lastSeen} withTime /></> : null,
            ]}
          />
          {standingCell(item)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<CrowdstrikeFalconComputerResult>[] = [
    { key: "computer", header: t("providers.crowdstrikeFalcon.computer"), width: proportional(1.4, { minWidth: 0 }), renderCell: computerCell },
    { key: "sensor", header: t("providers.crowdstrikeFalcon.falconSensor"), width: proportional(1.1, { minWidth: 0 }), renderCell: sensorCell },
    { key: "lastSeen", header: t("providers.common.lastSeen"), width: proportional(1.1, { minWidth: 0 }), renderCell: lastSeenCell },
    { key: "standing", header: t("providers.common.status"), width: proportional(1.0, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.crowdstrikeFalcon.crowdstrikeFalconManagedComputers")}
      data={computers}
      idKey="deviceId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function UnmatchedHostsTable({ hosts }: { hosts: readonly CrowdstrikeFalconUnmatchedHost[] }) {
  const { t } = useTranslation("evidence-connectors");
  const hostTitle = (host: CrowdstrikeFalconUnmatchedHost) => host.hostname?.trim() || host.deviceId;
  const hostSerial = (host: CrowdstrikeFalconUnmatchedHost) => host.serialNumber?.trim() || null;

  const narrowColumns: TableColumn<CrowdstrikeFalconUnmatchedHost>[] = [{
    key: "host",
    header: t("providers.crowdstrikeFalcon.falconHost"),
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
              host.agentVersion ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={t("providers.crowdstrikeFalcon.sensor", { v0: host.agentVersion })} /></MachineText> : null,
              host.lastSeen ? <>{t("providers.crowdstrikeFalcon.seen")} <DateText value={host.lastSeen} withTime /></> : t("providers.crowdstrikeFalcon.lastSeenNotReported"),
            ]}
          />
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<CrowdstrikeFalconUnmatchedHost>[] = [
    {
      key: "host",
      header: t("providers.crowdstrikeFalcon.falconHost"),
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
      header: t("providers.crowdstrikeFalcon.sensor2"),
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (host) => (
        host.agentVersion
          ? <MachineText><BreakAtSeparators value={host.agentVersion} /></MachineText>
          : <Text color="secondary">{t("providers.common.notReported")}</Text>
      ),
    },
    {
      key: "lastSeen",
      header: t("providers.common.lastSeen"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (host) => (
        host.lastSeen ? <DateText value={host.lastSeen} withTime /> : <Text color="secondary">{t("providers.common.notReported")}</Text>
      ),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.crowdstrikeFalcon.unmatchedFalconHosts")}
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
  const { t } = useTranslation("evidence-connectors");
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
      title={t("providers.crowdstrikeFalcon.managedComputers")}
      description={t("providers.crowdstrikeFalcon.latestDeviceRosterJoinedToFalconHostsBy")}
      actions={<ActionLink href={testHref(SENSOR_COVERAGE_RULE_ID)} label={t("providers.common.testSettings")} />}
    >
      <Facts placement="page" aria-label={t("providers.crowdstrikeFalcon.sensorCoverageParameters")}>
        <MetadataListItem label={t("providers.crowdstrikeFalcon.deviceRoster")}>{rosterFactText(run)}</MetadataListItem>
        <MetadataListItem label={t("providers.crowdstrikeFalcon.lastSeenWindow")}>{daysText(parameters.maxDaysSinceLastSeen)}</MetadataListItem>
        <MetadataListItem label={t("providers.crowdstrikeFalcon.withoutSerialAllowed")}>
          {parameters.maxComputersWithoutSerial === null ? t("providers.common.notSet") : String(parameters.maxComputersWithoutSerial)}
        </MetadataListItem>
        <MetadataListItem label={t("providers.crowdstrikeFalcon.excludedSerials")}>
          <BreakAtSeparators value={excludedSerialsText(parameters.excludedSerialNumbers)} />
        </MetadataListItem>
        {completedAssessment && (
          <MetadataListItem label={t("providers.crowdstrikeFalcon.covered")}>{t("providers.crowdstrikeFalcon.of", { v0: completedAssessment.covered, v1: completedAssessment.inScope })}</MetadataListItem>
        )}
      </Facts>

      {!completedAssessment ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : computers.length > 0 ? (
        <ComputersTable computers={computers} />
      ) : (
        <Text color="secondary">{t("providers.crowdstrikeFalcon.noManagedComputersInScopeInTheLatest")}</Text>
      )}

      {unmatchedHosts.length > 0 && (
        <Region
          level={3}
          title={t("providers.crowdstrikeFalcon.unmatchedFalconHosts")}
          meta={t("providers.crowdstrikeFalcon.hostsCount", { count: unmatchedHosts.length, amount: connectorCount(unmatchedHosts.length) })}
          description={t("providers.crowdstrikeFalcon.crowdstrikeFalconHostsThatDidNotMatchAn")}
        >
          <UnmatchedHostsTable hosts={unmatchedHosts} />
        </Region>
      )}
    </Region>
  );
}
