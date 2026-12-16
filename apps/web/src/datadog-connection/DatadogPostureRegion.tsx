import { connectorCount, connectorText, severityName } from "../connectors/connectorText";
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

const SEVERITY_ORDER: readonly (keyof DatadogSeverityCounts)[] = [
  "critical", "high", "medium", "low", "info", "other",
];

export function retentionDaysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2Count", { count: days, amount: connectorCount(days) });
}

function tierDaysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.none");
  return connectorText("providers.common.days2Count", { count: days, amount: connectorCount(days) });
}

function destinationLabel(type: string): string {
  return DESTINATION_LABELS[type.toLowerCase()] ?? type;
}

function severityLabel(value: string | null): string {
  if (!value) return connectorText("providers.common.notSpecified");
  const trimmed = value.trim();
  if (!trimmed) return connectorText("providers.common.notSpecified");
  return severityName(trimmed);
}

function severitySummary(counts: DatadogSeverityCounts): string {
  const parts = SEVERITY_ORDER
    .filter((key) => counts[key] > 0)
    .map((key) => connectorText("providers.datadog.severityCount", {
      amount: connectorCount(counts[key]),
      severity: severityName(key).toLowerCase(),
    }));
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
  const { t } = useTranslation("evidence-connectors");
  const indexCell = (item: DatadogIndexFinding) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
      {(item.filterQuery || item.isRateLimited) && (
        <InlineFacts
          items={[
            item.filterQuery
              ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={item.filterQuery} /></MachineText>
              : null,
            item.isRateLimited ? t("providers.datadog.rateLimited") : null,
          ]}
        />
      )}
    </TightStack>
  );

  const narrowColumns: TableColumn<DatadogIndexFinding>[] = [{
    key: "index",
    header: t("providers.datadog.logIndex"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
        <InlineFacts
          items={[
            t("providers.datadog.effective", { v0: tierDaysText(item.effectiveRetentionDays) }),
            item.standardRetentionDays !== null ? t("providers.datadog.standard", { v0: tierDaysText(item.standardRetentionDays) }) : null,
            item.flexRetentionDays !== null ? t("providers.datadog.flex", { v0: tierDaysText(item.flexRetentionDays) }) : null,
            item.isRateLimited ? t("providers.datadog.rateLimited") : null,
          ]}
        />
        <LifecycleText kind="datadog_index" state={item.standing} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<DatadogIndexFinding>[] = [
    { key: "index", header: t("providers.datadog.index"), width: proportional(1.5, { minWidth: 0 }), renderCell: indexCell },
    {
      key: "standard",
      header: t("providers.datadog.standard2"),
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.standardRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.standardRetentionDays)}
        </Text>
      ),
    },
    {
      key: "flex",
      header: t("providers.datadog.flexLogs"),
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.flexRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.flexRetentionDays)}
        </Text>
      ),
    },
    {
      key: "effective",
      header: t("providers.datadog.effective2"),
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.effectiveRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.effectiveRetentionDays)}
        </Text>
      ),
    },
    {
      key: "standing",
      header: t("providers.common.status"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => <LifecycleText kind="datadog_index" state={item.standing} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("providers.datadog.datadogLogIndexes")}
      data={indexes}
      idKey="name"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function LogArchivesTable({ archives }: { archives: readonly DatadogArchiveFinding[] }) {
  const { t } = useTranslation("evidence-connectors");
  const archiveCell = (item: DatadogArchiveFinding) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
      <MachineText type="supporting" color="secondary">
        <BreakAtSeparators value={t("providers.datadog.query", { v0: item.query || "*" })} />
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
    header: t("providers.datadog.logArchive"),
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
            t("providers.datadog.query", { v0: item.query || "*" }),
          ]}
        />
        <LifecycleText kind="datadog_archive" state={item.state} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<DatadogArchiveFinding>[] = [
    { key: "archive", header: t("providers.datadog.archive"), width: proportional(1.5, { minWidth: 0 }), renderCell: archiveCell },
    { key: "destination", header: t("providers.datadog.destination"), width: proportional(1.5, { minWidth: 0 }), renderCell: destinationCell },
    {
      key: "state",
      header: t("providers.datadog.state"),
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (item) => <LifecycleText kind="datadog_archive" state={item.state} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("providers.datadog.datadogLogArchives")}
      data={archives}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function DetectionRulesTable({ rules }: { rules: readonly DatadogDetectionRuleSummary[] }) {
  const { t } = useTranslation("evidence-connectors");
  const narrowColumns: TableColumn<DatadogDetectionRuleSummary>[] = [{
    key: "rule",
    header: t("providers.datadog.detectionRule"),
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
      header: t("providers.datadog.rule"),
      width: proportional(1.8, { minWidth: 0 }),
      renderCell: (item) => <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>,
    },
    {
      key: "source",
      header: t("providers.datadog.source"),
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
      header: t("providers.datadog.highestSeverity"),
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
      aria-label={t("providers.datadog.datadogDetectionRules")}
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
  const { t } = useTranslation("evidence-connectors");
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
    ? t("providers.common.notRead2")
    : assessment.requiredRetentionDays !== null
      ? t("providers.datadog.ofMeetingRetention", { v0: assessment.indexesMeetingRetention, v1: assessment.indexesTotal })
      : t("providers.datadog.indexesSeen", { count: assessment.indexesTotal, amount: connectorCount(assessment.indexesTotal) });

  const archiveCountTotal = assessment
    ? assessment.workingArchives + assessment.failingArchives + assessment.unknownArchives
    : 0;

  const archiveSummary = !assessment || !archivesReadable
    ? t("providers.common.notRead2")
    : archiveCountTotal === 0
      ? t("providers.datadog.noneConfigured")
      : t("providers.datadog.ofWorking", { v0: assessment.workingArchives, v1: archiveCountTotal });

  const ruleCount = assessment?.enabledDetectionRulesTotal ?? 0;
  const ruleSummary = t("providers.datadog.rulesTotal", { count: ruleCount, amount: connectorCount(ruleCount) });
  const detectionSummary = !assessment || (!securityRulesReadable && !monitorsReadable)
    ? t("providers.common.notRead2")
    : securityRulesDecided && monitorsReadable
      ? ruleSummary
      : t("providers.datadog.partial", { v0: ruleSummary });

  return (
    <Region
      title={t("providers.datadog.observedLogPosture")}
      description={t("providers.datadog.logIndexRetentionArchiveDestinationsAndActiveDetection")}
      actions={<ActionLink href={testHref(DATADOG_RULE_ID)} label={t("providers.common.testSettings")} />}
    >
      {showDetails && assessment && (
        <Facts placement="page" aria-label={t("providers.datadog.observedLogPostureSummary")}>
          <MetadataListItem label={t("providers.datadog.logIndexes")}>{indexRetentionSummary}</MetadataListItem>
          <MetadataListItem label={t("providers.datadog.workingArchives")}>{archiveSummary}</MetadataListItem>
          <MetadataListItem label={t("providers.datadog.activeDetectionRules")}>{detectionSummary}</MetadataListItem>
        </Facts>
      )}

      {!showDetails || !assessment ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : (
        <>
          <Region
            level={3}
            title={t("providers.datadog.logIndexes")}
            meta={assessment.indexes.length > 0
              ? t("providers.datadog.indexesTotal", { count: assessment.indexes.length, amount: connectorCount(assessment.indexes.length) })
              : undefined}
            description={t("providers.datadog.effectiveRetentionIsTheGreaterOfStandardTier")}
          >
            {assessment.indexes.length > 0 ? (
              <LogIndexesTable indexes={assessment.indexes} />
            ) : !indexesReadable ? (
              <Text color="secondary">{t("providers.datadog.logIndexesCouldNotBeReadInThe")}</Text>
            ) : (
              <Text color="secondary">{t("providers.datadog.noDatadogLogIndexesWereReturnedByThe")}</Text>
            )}
          </Region>

          <Region
            level={3}
            title={t("providers.datadog.logArchives")}
            meta={assessment.archives.length > 0
              ? t("providers.datadog.archivesTotal", { count: assessment.archives.length, amount: connectorCount(assessment.archives.length) })
              : undefined}
            description={t("providers.datadog.configuredExternalArchiveDestinationsAndTheirReportedDelivery")}
          >
            {assessment.archives.length > 0 ? (
              <LogArchivesTable archives={assessment.archives} />
            ) : !archivesReadable ? (
              <Text color="secondary">{t("providers.datadog.logArchivesCouldNotBeReadInThe")}</Text>
            ) : (
              <Text color="secondary">{t("providers.datadog.noDatadogLogArchivesAreConfigured")}</Text>
            )}
          </Region>

          <Region
            level={3}
            title={t("providers.datadog.detectionRulesAndAlertMonitors")}
            meta={securityRulesDecided && monitorsReadable
              ? t("providers.datadog.enabledRules", { count: assessment.enabledDetectionRulesTotal, amount: connectorCount(assessment.enabledDetectionRulesTotal) })
              : undefined}
            description={t("providers.datadog.enabledCloudSIEMSecurityDetectionRulesAndActive")}
          >
            {(securityRulesDecided || monitorsReadable || assessment.detectionRules.length > 0) && (
              <Facts placement="page" aria-label={t("providers.datadog.detectionRuleBreakdown")}>
                <MetadataListItem label={t("providers.datadog.cloudSIEMRules")}>
                  {securityRulesNotLicensed
                    ? t("providers.datadog.notEnabledOnPlan")
                    : securityRulesReadable
                      ? t("providers.datadog.enabled", { v0: assessment.enabledSecurityRules })
                      : t("providers.common.notRead2")}
                </MetadataListItem>
                <MetadataListItem label={t("providers.datadog.logAuditAndEventMonitors")}>
                  {monitorsReadable ? t("providers.datadog.active3", { v0: assessment.activeLogMonitors }) : t("providers.common.notRead2")}
                </MetadataListItem>
                <MetadataListItem label={t("providers.datadog.allActiveMonitors")}>
                  {monitorsReadable ? connectorCount(assessment.activeMonitorsTotal) : t("providers.common.notRead2")}
                </MetadataListItem>
                <MetadataListItem label={t("providers.datadog.severities")}>
                  {severitySummary(assessment.severityCounts)}
                </MetadataListItem>
              </Facts>
            )}
            {assessment.detectionRules.length > 0 ? (
              <DetectionRulesTable rules={assessment.detectionRules} />
            ) : !securityRulesDecided && !monitorsReadable ? (
              <Text color="secondary">{t("providers.datadog.detectionRulesAndMonitorsCouldNotBeRead")}</Text>
            ) : securityRulesNotLicensed && !monitorsReadable ? (
              <Text color="secondary">
                {t("providers.datadog.cloudSIEMIsNotEnabledOnThisDatadog")}
              </Text>
            ) : !securityRulesDecided || !monitorsReadable ? (
              <Text color="secondary">
                {t("providers.datadog.noEnabledDetectionRulesWereReadFromThe")}
              </Text>
            ) : securityRulesNotLicensed ? (
              <Text color="secondary">
                {t("providers.datadog.cloudSIEMIsNotEnabledOnThisDatadog2")}
              </Text>
            ) : (
              <Text color="secondary">
                {t("providers.datadog.noEnabledCloudSIEMDetectionRulesOrActive")}
              </Text>
            )}
          </Region>

          {(assessment.sourcesWithoutRetention.length > 0 || assessment.sourcesWithoutArchive.length > 0) && (
            <Region
              level={3}
              title={t("providers.datadog.sourcesWithoutRetentionOrArchive")}
              description={t("providers.datadog.datadogLogSourcesThatLackedConfiguredRetentionOr")}
            >
              <Rows aria-label={t("providers.datadog.sourcesWithoutRetentionOrArchive")}>
                {assessment.sourcesWithoutRetention.map((source) => (
                  <ListItem
                    key={`retention:${source}`}
                    label={<BreakAtSeparators value={source} />}
                    description={<Text color="secondary">{t("providers.datadog.noLogRetentionConfigured")}</Text>}
                  />
                ))}
                {assessment.sourcesWithoutArchive.map((source) => (
                  <ListItem
                    key={`archive:${source}`}
                    label={<BreakAtSeparators value={source} />}
                    description={<Text color="secondary">{t("providers.datadog.noWorkingLogArchiveCoversThisSource")}</Text>}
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
