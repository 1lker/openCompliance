import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Facts, InlineFacts, MachineText, Region, RegisterTable, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  DATADOG_RULE_ID,
  type DatadogArchiveFinding,
  type DatadogConnection,
  type DatadogDetectionRuleSummary,
  type DatadogIndexFinding,
  type DatadogSeverityCounts,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

const DESTINATION_LABELS: Readonly<Record<string, string>> = {
  s3: "Amazon S3",
  gcs: "Google Cloud Storage",
  azure: "Azure Blob Storage",
};

const SOURCE_LABELS: Readonly<Record<DatadogDetectionRuleSummary["source"], string>> = {
  security_monitoring: "Cloud SIEM",
  get monitor() { return connectorText("providers.datadog.monitor"); },
};

const SEVERITY_ORDER: ReadonlyArray<{ key: keyof DatadogSeverityCounts; label: string }> = [
  { key: "critical", label: "critical" },
  { key: "high", label: "high" },
  { key: "medium", label: "medium" },
  { key: "low", label: "low" },
  { key: "info", label: "info" },
  { key: "other", label: "other" },
];

export function retentionDaysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2Count", { count: days, amount: formatCount(days) });
}

function tierDaysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.none");
  return connectorText("providers.common.days2Count", { count: days, amount: formatCount(days) });
}

function destinationLabel(type: string): string {
  return DESTINATION_LABELS[type.toLowerCase()] ?? type;
}

function severityLabel(value: string | null): string {
  if (!value) return connectorText("providers.common.notSpecified");
  const trimmed = value.trim();
  if (!trimmed) return connectorText("providers.common.notSpecified");
  return trimmed.charAt(0).toUpperCase() + trimmed.slice(1).toLowerCase();
}

function severitySummary(counts: DatadogSeverityCounts): string {
  const parts = SEVERITY_ORDER
    .filter(({ key }) => counts[key] > 0)
    .map(({ key, label }) => `${counts[key]} ${label}`);
  return parts.length > 0 ? parts.join(" · ") : connectorText("providers.datadog.noneReported");
}

function notEvaluatedReason(connection: DatadogConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.datadog.noRunYetReconnectDatadogToInspectLog")
      : connectorText("providers.datadog.noRunYetChooseRunNowToRead2");
  }
  if (run.failure !== null) {
    return connectorText("providers.datadog.theLatestRunCouldNotReadDatadogConfiguration");
  }
  if (connection.permissions.some((item) => item.granted === false) || run.assessment.missingPermissions.length > 0) {
    return connectorText("providers.datadog.datadogRefusedOneOrMoreRequiredReadPermissions");
  }
  if (connection.health === "revoked") {
    return connectorText("providers.datadog.datadogRefusedTheAPIOrApplicationKeySo");
  }
  if (run.assessment.coverageReasons.includes("out_of_licence")) {
    return connectorText("providers.datadog.logManagementIndexesOrArchivesAreNotEnabled");
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return connectorText("providers.datadog.datadogRateLimitedTheLatestRunSoLog");
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return connectorText("providers.datadog.aDatadogListingEndedEarlyDuringPaginationSo");
  }
  return connectorText("providers.datadog.theLatestRunDidNotReadDatadogIn");
}

function LogIndexesTable({ indexes }: { indexes: readonly DatadogIndexFinding[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const indexCell = (item: DatadogIndexFinding) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
      {(item.filterQuery || item.isRateLimited) && (
        <InlineFacts
          items={[
            item.filterQuery
              ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={item.filterQuery} /></MachineText>
              : null,
            item.isRateLimited ? tProvider("providers.datadog.rateLimited") : null,
          ]}
        />
      )}
    </TightStack>
  );

  const narrowColumns: TableColumn<DatadogIndexFinding>[] = [{
    key: "index",
    header: tProvider("providers.datadog.logIndex"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
        <InlineFacts
          items={[
            tProvider("providers.datadog.effective", { v0: tierDaysText(item.effectiveRetentionDays) }),
            item.standardRetentionDays !== null ? tProvider("providers.datadog.standard", { v0: tierDaysText(item.standardRetentionDays) }) : null,
            item.flexRetentionDays !== null ? tProvider("providers.datadog.flex", { v0: tierDaysText(item.flexRetentionDays) }) : null,
            item.isRateLimited ? tProvider("providers.datadog.rateLimited") : null,
          ]}
        />
        <LifecycleText kind="datadog_index" state={item.standing} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<DatadogIndexFinding>[] = [
    { key: "index", header: tProvider("providers.datadog.index"), width: proportional(1.5, { minWidth: 0 }), renderCell: indexCell },
    {
      key: "standard",
      header: tProvider("providers.datadog.standard2"),
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.standardRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.standardRetentionDays)}
        </Text>
      ),
    },
    {
      key: "flex",
      header: tProvider("providers.datadog.flexLogs"),
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.flexRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.flexRetentionDays)}
        </Text>
      ),
    },
    {
      key: "effective",
      header: tProvider("providers.datadog.effective2"),
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.effectiveRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.effectiveRetentionDays)}
        </Text>
      ),
    },
    {
      key: "standing",
      header: tProvider("providers.common.status"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => <LifecycleText kind="datadog_index" state={item.standing} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={tProvider("providers.datadog.datadogLogIndexes")}
      data={indexes}
      idKey="name"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function LogArchivesTable({ archives }: { archives: readonly DatadogArchiveFinding[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const archiveCell = (item: DatadogArchiveFinding) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
      <MachineText type="supporting" color="secondary">
        <BreakAtSeparators value={tProvider("providers.datadog.query", { v0: item.query || "*" })} />
      </MachineText>
    </TightStack>
  );

  const destinationCell = (item: DatadogArchiveFinding) => (
    <TightStack>
      <Text>{destinationLabel(item.destinationType)}</Text>
      {item.destinationTarget && (
        <MachineText type="supporting" color="secondary">
          <BreakAtSeparators value={item.destinationTarget} />
        </MachineText>
      )}
    </TightStack>
  );

  const narrowColumns: TableColumn<DatadogArchiveFinding>[] = [{
    key: "archive",
    header: tProvider("providers.datadog.logArchive"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
        <InlineFacts
          items={[
            destinationLabel(item.destinationType),
            item.destinationTarget
              ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={item.destinationTarget} /></MachineText>
              : null,
            tProvider("providers.datadog.query", { v0: item.query || "*" }),
          ]}
        />
        <LifecycleText kind="datadog_archive" state={item.state} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<DatadogArchiveFinding>[] = [
    { key: "archive", header: tProvider("providers.datadog.archive"), width: proportional(1.5, { minWidth: 0 }), renderCell: archiveCell },
    { key: "destination", header: tProvider("providers.datadog.destination"), width: proportional(1.5, { minWidth: 0 }), renderCell: destinationCell },
    {
      key: "state",
      header: tProvider("providers.datadog.state"),
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (item) => <LifecycleText kind="datadog_archive" state={item.state} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={tProvider("providers.datadog.datadogLogArchives")}
      data={archives}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function DetectionRulesTable({ rules }: { rules: readonly DatadogDetectionRuleSummary[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const narrowColumns: TableColumn<DatadogDetectionRuleSummary>[] = [{
    key: "rule",
    header: tProvider("providers.datadog.detectionRule"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
        <InlineFacts
          items={[
            SOURCE_LABELS[item.source],
            item.ruleType,
            severityLabel(item.highestSeverity),
          ]}
        />
      </TightStack>
    ),
  }];

  const columns: TableColumn<DatadogDetectionRuleSummary>[] = [
    {
      key: "name",
      header: tProvider("providers.datadog.rule"),
      width: proportional(1.8, { minWidth: 0 }),
      renderCell: (item) => <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>,
    },
    {
      key: "source",
      header: tProvider("providers.datadog.source"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => (
        <TightStack>
          <Text>{SOURCE_LABELS[item.source]}</Text>
          <Text type="supporting" color="secondary">{item.ruleType}</Text>
        </TightStack>
      ),
    },
    {
      key: "severity",
      header: tProvider("providers.datadog.highestSeverity"),
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.highestSeverity ? undefined : "secondary"}>
          {severityLabel(item.highestSeverity)}
        </Text>
      ),
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={tProvider("providers.datadog.datadogDetectionRules")}
      data={rules}
      idKey={(item) => `${item.source}:${item.id}`}
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Observed Datadog log indexes, archives, enabled Cloud SIEM detection rules and log, audit, or
 * event alert monitors, and any sources lacking retention or archive coverage from the latest run.
 */
export default function DatadogPostureRegion({ connection }: {
  connection: DatadogConnection;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { latestRun: run } = connection;
  const assessment = run && run.failure === null ? run.assessment : null;
  const completeRead = assessment !== null && hasCompleteCollection(assessment);
  const status = assessment && run ? run.endpointStatus : null;
  const indexesReadable = status?.indexes === "readable";
  const archivesReadable = status?.archives === "readable";
  const securityRulesReadable = status?.securityRules === "readable";
  const securityRulesNotLicensed = status?.securityRules === "not_licensed";
  const securityRulesDecided = securityRulesReadable || securityRulesNotLicensed;
  const monitorsReadable = status?.monitors === "readable";
  const anyEndpointReadable = indexesReadable || archivesReadable || securityRulesReadable || monitorsReadable;
  const hasPartialObservations = assessment !== null && (
    assessment.indexes.length > 0
    || assessment.archives.length > 0
    || assessment.detectionRules.length > 0
    || assessment.sourcesWithoutRetention.length > 0
    || assessment.sourcesWithoutArchive.length > 0
  );
  const showDetails = completeRead || anyEndpointReadable || hasPartialObservations;

  const indexRetentionSummary = !assessment || !indexesReadable
    ? tProvider("providers.common.notRead2")
    : assessment.requiredRetentionDays !== null
      ? tProvider("providers.datadog.ofMeetingRetention", { v0: assessment.indexesMeetingRetention, v1: assessment.indexesTotal })
      : tProvider("providers.datadog.indexesSeen", { count: assessment.indexesTotal, amount: formatCount(assessment.indexesTotal) });

  const archiveCountTotal = assessment
    ? assessment.workingArchives + assessment.failingArchives + assessment.unknownArchives
    : 0;

  const archiveSummary = !assessment || !archivesReadable
    ? tProvider("providers.common.notRead2")
    : archiveCountTotal === 0
      ? tProvider("providers.datadog.noneConfigured")
      : tProvider("providers.datadog.ofWorking", { v0: assessment.workingArchives, v1: archiveCountTotal });

  const detectionSummary = !assessment || (!securityRulesReadable && !monitorsReadable)
    ? tProvider("providers.common.notRead2")
    : securityRulesDecided && monitorsReadable
      ? tProvider("providers.datadog.enabledRules", { count: assessment.enabledDetectionRulesTotal, amount: formatCount(assessment.enabledDetectionRulesTotal) })
      : tProvider("providers.datadog.partial", { v0: tProvider("providers.datadog.enabledRules", { count: assessment.enabledDetectionRulesTotal, amount: formatCount(assessment.enabledDetectionRulesTotal) })

  return (
    <Region
      title={tProvider("providers.datadog.observedLogPosture")}
      description={tProvider("providers.datadog.logIndexRetentionArchiveDestinationsAndActiveDetection")}
      actions={<ActionLink href={testHref(DATADOG_RULE_ID)} label={tProvider("providers.common.testSettings")} />}
    >
      {showDetails && assessment && (
        <Facts placement="page" aria-label={tProvider("providers.datadog.observedLogPostureSummary")}>
          <MetadataListItem label={tProvider("providers.datadog.logIndexes")}>{indexRetentionSummary}</MetadataListItem>
          <MetadataListItem label={tProvider("providers.datadog.workingArchives")}>{archiveSummary}</MetadataListItem>
          <MetadataListItem label={tProvider("providers.datadog.activeDetectionRules")}>{detectionSummary}</MetadataListItem>
        </Facts>
      )}

      {!showDetails || !assessment ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : (
        <>
          <Region
            level={3}
            title={tProvider("providers.datadog.logIndexes")}
            meta={assessment.indexes.length > 0
              ? countLabel(assessment.indexes.length, "index", "indexes")
              : undefined}
            description={tProvider("providers.datadog.effectiveRetentionIsTheGreaterOfStandardTier")}
          >
            {assessment.indexes.length > 0 ? (
              <LogIndexesTable indexes={assessment.indexes} />
            ) : !indexesReadable ? (
              <Text color="secondary">{tProvider("providers.datadog.logIndexesCouldNotBeReadInThe")}</Text>
            ) : (
              <Text color="secondary">{tProvider("providers.datadog.noDatadogLogIndexesWereReturnedByThe")}</Text>
            )}
          </Region>

          <Region
            level={3}
            title={tProvider("providers.datadog.logArchives")}
            meta={assessment.archives.length > 0
              ? countLabel(assessment.archives.length, "archive", "archives")
              : undefined}
            description={tProvider("providers.datadog.configuredExternalArchiveDestinationsAndTheirReportedDelivery")}
          >
            {assessment.archives.length > 0 ? (
              <LogArchivesTable archives={assessment.archives} />
            ) : !archivesReadable ? (
              <Text color="secondary">{tProvider("providers.datadog.logArchivesCouldNotBeReadInThe")}</Text>
            ) : (
              <Text color="secondary">{tProvider("providers.datadog.noDatadogLogArchivesAreConfigured")}</Text>
            )}
          </Region>

          <Region
            level={3}
            title={tProvider("providers.datadog.detectionRulesAndAlertMonitors")}
            meta={securityRulesDecided && monitorsReadable
              ? tProvider("providers.datadog.enabledRules", { count: assessment.enabledDetectionRulesTotal, amount: formatCount(assessment.enabledDetectionRulesTotal) })
              : undefined}
            description={tProvider("providers.datadog.enabledCloudSIEMSecurityDetectionRulesAndActive")}
          >
            {(securityRulesDecided || monitorsReadable || assessment.detectionRules.length > 0) && (
              <Facts placement="page" aria-label={tProvider("providers.datadog.detectionRuleBreakdown")}>
                <MetadataListItem label={tProvider("providers.datadog.cloudSIEMRules")}>
                  {securityRulesNotLicensed
                    ? tProvider("providers.datadog.notEnabledOnPlan")
                    : securityRulesReadable
                      ? tProvider("providers.datadog.enabled", { v0: assessment.enabledSecurityRules })
                      : tProvider("providers.common.notRead2")}
                </MetadataListItem>
                <MetadataListItem label={tProvider("providers.datadog.logAuditAndEventMonitors")}>
                  {monitorsReadable ? tProvider("providers.datadog.active3", { v0: assessment.activeLogMonitors }) : tProvider("providers.common.notRead2")}
                </MetadataListItem>
                <MetadataListItem label={tProvider("providers.datadog.allActiveMonitors")}>
                  {monitorsReadable ? String(assessment.activeMonitorsTotal) : tProvider("providers.common.notRead2")}
                </MetadataListItem>
                <MetadataListItem label={tProvider("providers.datadog.severities")}>
                  {severitySummary(assessment.severityCounts)}
                </MetadataListItem>
              </Facts>
            )}
            {assessment.detectionRules.length > 0 ? (
              <DetectionRulesTable rules={assessment.detectionRules} />
            ) : !securityRulesDecided && !monitorsReadable ? (
              <Text color="secondary">{tProvider("providers.datadog.detectionRulesAndMonitorsCouldNotBeRead")}</Text>
            ) : securityRulesNotLicensed && !monitorsReadable ? (
              <Text color="secondary">
                {tProvider("providers.datadog.cloudSIEMIsNotEnabledOnThisDatadog")}
              </Text>
            ) : !securityRulesDecided || !monitorsReadable ? (
              <Text color="secondary">
                {tProvider("providers.datadog.noEnabledDetectionRulesWereReadFromThe")}
              </Text>
            ) : securityRulesNotLicensed ? (
              <Text color="secondary">
                {tProvider("providers.datadog.cloudSIEMIsNotEnabledOnThisDatadog2")}
              </Text>
            ) : (
              <Text color="secondary">
                {tProvider("providers.datadog.noEnabledCloudSIEMDetectionRulesOrActive")}
              </Text>
            )}
          </Region>

          {(assessment.sourcesWithoutRetention.length > 0 || assessment.sourcesWithoutArchive.length > 0) && (
            <Region
              level={3}
              title={tProvider("providers.datadog.sourcesWithoutRetentionOrArchive")}
              description={tProvider("providers.datadog.datadogLogSourcesThatLackedConfiguredRetentionOr")}
            >
              <Rows aria-label={tProvider("providers.datadog.sourcesWithoutRetentionOrArchive")}>
                {assessment.sourcesWithoutRetention.map((source) => (
                  <ListItem
                    key={`retention:${source}`}
                    label={<BreakAtSeparators value={source} />}
                    description={<Text color="secondary">{tProvider("providers.datadog.noLogRetentionConfigured")}</Text>}
                  />
                ))}
                {assessment.sourcesWithoutArchive.map((source) => (
                  <ListItem
                    key={`archive:${source}`}
                    label={<BreakAtSeparators value={source} />}
                    description={<Text color="secondary">{tProvider("providers.datadog.noWorkingLogArchiveCoversThisSource")}</Text>}
                  />
                ))}
              </Rows>
            </Region>
          )}
        </>
      )}
    </Region>
  );
}
