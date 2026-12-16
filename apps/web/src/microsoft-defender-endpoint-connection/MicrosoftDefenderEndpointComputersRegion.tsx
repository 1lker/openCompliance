import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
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
import { ActionLink } from "../ui/layout/ActionLink";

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
    return <Text color="secondary">{connectorText("providers.microsoftDefenderEndpoint.noMatch")}</Text>;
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
  return lastSeen ? <DateText value={lastSeen} withTime /> : <Text color="secondary">{connectorText("providers.common.never")}</Text>;
}

function ManagedComputersTable({ computers }: { computers: readonly MicrosoftDefenderEndpointComputerResult[] }) {
  const { t } = useTranslation("evidence-connectors");
  const standing = (item: MicrosoftDefenderEndpointComputerResult) => (
    <LifecycleText kind="microsoft_defender_endpoint_computer" state={item.standing} />
  );

  const narrowColumns: TableColumn<MicrosoftDefenderEndpointComputerResult>[] = [{
    key: "computer",
    header: t("providers.common.computer"),
    width: proportional(1),
    renderCell: (item) => {
      const matchSummary = item.matchedBy
        ? MATCHED_BY_LABELS[item.matchedBy]
        : item.matchedMachineId
          ? t("providers.microsoftDefenderEndpoint.matchedDefenderMachine")
          : t("providers.microsoftDefenderEndpoint.noDefenderMatch");
      return (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={computerDisplayName(item)} /></Text>
          <InlineFacts
            items={[
              PLATFORM_LABELS[item.platform],
              matchSummary,
              item.lastSeen ? <>{t("providers.microsoftDefenderEndpoint.lastSeen")} <DateText value={item.lastSeen} withTime /></> : t("providers.microsoftDefenderEndpoint.neverSeen"),
            ]}
          />
          {standing(item)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<MicrosoftDefenderEndpointComputerResult>[] = [
    { key: "computer", header: t("providers.common.computer"), width: proportional(1.4, { minWidth: 0 }), renderCell: computerCell },
    {
      key: "machine",
      header: t("providers.microsoftDefenderEndpoint.defenderMachine"),
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: defenderMachineCell,
    },
    {
      key: "lastSeen",
      header: t("providers.microsoftDefenderEndpoint.lastSeen"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => lastSeenCell(item.lastSeen),
    },
    { key: "standing", header: t("providers.common.standing"), width: proportional(1.1, { minWidth: 0 }), renderCell: standing },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.common.managedComputers")}
      data={computers}
      idKey="deviceId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function UnmatchedMachinesTable({ machines }: { machines: readonly MicrosoftDefenderEndpointUnmatchedMachine[] }) {
  const { t } = useTranslation("evidence-connectors");
  const onboardingSummary = (item: MicrosoftDefenderEndpointUnmatchedMachine) => {
    const status = item.onboardingStatus?.trim() || t("providers.common.unknown");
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
    header: t("providers.microsoftDefenderEndpoint.machine"),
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
              item.osPlatform?.trim() || t("providers.common.platformNotReported"),
              item.onboardingStatus?.trim() || t("providers.microsoftDefenderEndpoint.unknownOnboarding"),
              item.lastSeen ? <>{t("providers.microsoftDefenderEndpoint.lastSeen")} <DateText value={item.lastSeen} withTime /></> : t("providers.microsoftDefenderEndpoint.neverSeen"),
            ]}
          />
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<MicrosoftDefenderEndpointUnmatchedMachine>[] = [
    {
      key: "machine",
      header: t("providers.microsoftDefenderEndpoint.machine"),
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
                item.osPlatform?.trim() || t("providers.common.platformNotReported"),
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
      header: t("providers.microsoftDefenderEndpoint.onboarding"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: onboardingSummary,
    },
    {
      key: "lastSeen",
      header: t("providers.microsoftDefenderEndpoint.lastSeen"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => lastSeenCell(item.lastSeen),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.microsoftDefenderEndpoint.unmatchedDefenderMachines")}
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
  const { t } = useTranslation("evidence-connectors");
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
    <>{t("providers.microsoftDefenderEndpoint.roster")} <DateText value={completedAssessment.rosterAsOf} withTime /></>
  ) : undefined;

  return (
    <Region
      title={t("providers.common.managedComputers")}
      meta={regionMeta}
      description={t("providers.microsoftDefenderEndpoint.matchedAgainstTheDeviceRosterByEntraDevice")}
      actions={<ActionLink href={testHref(SENSOR_COVERAGE_RULE_ID)} label={t("providers.common.testSettings2")} />}
    >
      <Facts placement="page" aria-label={t("providers.microsoftDefenderEndpoint.sensorCoverageSettings")}>
        <MetadataListItem label={t("providers.microsoftDefenderEndpoint.lastSeenWindow")}>
          {formatLastSeenWindow(settings.maxDaysSinceLastSeen)}
        </MetadataListItem>
        <MetadataListItem label={t("providers.microsoftDefenderEndpoint.excludedDeviceNames")}>
          <BreakAtSeparators value={excludedText} />
        </MetadataListItem>
        {completedAssessment && (
          <MetadataListItem label={t("providers.microsoftDefenderEndpoint.onboarded")}>
            {t("providers.common.of2", { v0: formatCount(completedAssessment.onboarded), v1: formatCount(completedAssessment.inScope) })}
          </MetadataListItem>
        )}
      </Facts>

      {!run ? (
        <Text color="secondary">
          {disconnected
            ? t("providers.microsoftDefenderEndpoint.noRunYetReconnectMicrosoftDefenderForEndpoint")
            : t("providers.microsoftDefenderEndpoint.noRunYetChooseToMatchTheWorkspace", { v0: runLabel })}
        </Text>
      ) : run.failure !== null ? (
        <Text color="secondary">
          {t("providers.microsoftDefenderEndpoint.theLatestRunCouldNotReadMachinesFrom")}
        </Text>
      ) : !completedAssessment ? (
        <Text color="secondary">
          {isMissingOrIncompleteRoster(connection)
            ? run.assessment.rosterSource
              ? t("providers.microsoftDefenderEndpoint.theLatestDeviceRosterFromIsIncompleteSo", { v0: run.assessment.rosterSource })
              : t("providers.microsoftDefenderEndpoint.noDeviceRosterIsRecordedForThisWorkspace")
            : isNoMachinesInRetention(connection)
              ? t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointReturnedNoMachinesIn")
              : t("providers.microsoftDefenderEndpoint.theLatestRunDidNotReadMicrosoftDefender")}
        </Text>
      ) : inScopeComputers.length === 0 ? (
        <Text color="secondary">{t("providers.microsoftDefenderEndpoint.noManagedComputersFromTheDeviceRosterWere")}</Text>
      ) : (
        <ManagedComputersTable computers={inScopeComputers} />
      )}

      {unmatchedMachines.length > 0 && (
        <Region
          level={3}
          title={t("providers.microsoftDefenderEndpoint.unmatchedDefenderMachines")}
          meta={t("providers.microsoftDefenderEndpoint.machines", { count: unmatchedMachines.length, amount: formatCount(unmatchedMachines.length) })}
          description={t("providers.microsoftDefenderEndpoint.notUniquelyMatchedToADeviceRosterComputer")}
        >
          <UnmatchedMachinesTable machines={unmatchedMachines} />
        </Region>
      )}
    </Region>
  );
}
