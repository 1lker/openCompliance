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
  monitor: "Monitor",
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
  if (days === null) return "Not set";
  return days === 1 ? "1 day" : `${days} days`;
}

function tierDaysText(days: number | null): string {
  if (days === null) return "None";
  return days === 1 ? "1 day" : `${days} days`;
}

function countLabel(total: number, one: string, many: string): string {
  return total === 1 ? `1 ${one}` : `${total} ${many}`;
}

function destinationLabel(type: string): string {
  return DESTINATION_LABELS[type.toLowerCase()] ?? type;
}

function severityLabel(value: string | null): string {
  if (!value) return "Not specified";
  const trimmed = value.trim();
  if (!trimmed) return "Not specified";
  return trimmed.charAt(0).toUpperCase() + trimmed.slice(1).toLowerCase();
}

function severitySummary(counts: DatadogSeverityCounts): string {
  const parts = SEVERITY_ORDER
    .filter(({ key }) => counts[key] > 0)
    .map(({ key, label }) => `${counts[key]} ${label}`);
  return parts.length > 0 ? parts.join(" · ") : "None reported";
}

function notEvaluatedReason(connection: DatadogConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect Datadog to inspect log indexes, archives, and detection rules."
      : "No run yet. Choose Run now to read log indexes, archives, Cloud SIEM detection rules, and alert monitors from Datadog.";
  }
  if (run.failure !== null) {
    return "The latest run could not read Datadog configuration, so no log posture findings were recorded.";
  }
  if (connection.permissions.some((item) => item.granted === false) || run.assessment.missingPermissions.length > 0) {
    return "Datadog refused one or more required read permissions, so log posture could not be evaluated completely.";
  }
  if (connection.health === "revoked") {
    return "Datadog refused the API or application key, so no log posture findings were recorded.";
  }
  if (run.assessment.coverageReasons.includes("out_of_licence")) {
    return "Log Management indexes or archives are not enabled on this organization, so log posture could not be evaluated completely.";
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return "Datadog rate-limited the latest run, so log posture could not be evaluated completely.";
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return "A Datadog listing ended early during pagination, so log posture could not be evaluated completely.";
  }
  return "The latest run did not read Datadog in full, so log posture could not be evaluated completely.";
}

function LogIndexesTable({ indexes }: { indexes: readonly DatadogIndexFinding[] }) {
  const indexCell = (item: DatadogIndexFinding) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
      {(item.filterQuery || item.isRateLimited) && (
        <InlineFacts
          items={[
            item.filterQuery
              ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={item.filterQuery} /></MachineText>
              : null,
            item.isRateLimited ? "Rate limited" : null,
          ]}
        />
      )}
    </TightStack>
  );

  const narrowColumns: TableColumn<DatadogIndexFinding>[] = [{
    key: "index",
    header: "Log index",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
        <InlineFacts
          items={[
            `Effective: ${tierDaysText(item.effectiveRetentionDays)}`,
            item.standardRetentionDays !== null ? `Standard: ${tierDaysText(item.standardRetentionDays)}` : null,
            item.flexRetentionDays !== null ? `Flex: ${tierDaysText(item.flexRetentionDays)}` : null,
            item.isRateLimited ? "Rate limited" : null,
          ]}
        />
        <LifecycleText kind="datadog_index" state={item.standing} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<DatadogIndexFinding>[] = [
    { key: "index", header: "Index", width: proportional(1.5, { minWidth: 0 }), renderCell: indexCell },
    {
      key: "standard",
      header: "Standard",
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.standardRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.standardRetentionDays)}
        </Text>
      ),
    },
    {
      key: "flex",
      header: "Flex Logs",
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.flexRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.flexRetentionDays)}
        </Text>
      ),
    },
    {
      key: "effective",
      header: "Effective",
      width: proportional(0.75, { minWidth: 0 }),
      renderCell: (item) => (
        <Text color={item.effectiveRetentionDays === null ? "secondary" : undefined}>
          {tierDaysText(item.effectiveRetentionDays)}
        </Text>
      ),
    },
    {
      key: "standing",
      header: "Status",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => <LifecycleText kind="datadog_index" state={item.standing} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="Datadog log indexes"
      data={indexes}
      idKey="name"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function LogArchivesTable({ archives }: { archives: readonly DatadogArchiveFinding[] }) {
  const archiveCell = (item: DatadogArchiveFinding) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>
      <MachineText type="supporting" color="secondary">
        <BreakAtSeparators value={`Query: ${item.query || "*"}`} />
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
    header: "Log archive",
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
            `Query: ${item.query || "*"}`,
          ]}
        />
        <LifecycleText kind="datadog_archive" state={item.state} />
      </TightStack>
    ),
  }];

  const columns: TableColumn<DatadogArchiveFinding>[] = [
    { key: "archive", header: "Archive", width: proportional(1.5, { minWidth: 0 }), renderCell: archiveCell },
    { key: "destination", header: "Destination", width: proportional(1.5, { minWidth: 0 }), renderCell: destinationCell },
    {
      key: "state",
      header: "State",
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (item) => <LifecycleText kind="datadog_archive" state={item.state} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="Datadog log archives"
      data={archives}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function DetectionRulesTable({ rules }: { rules: readonly DatadogDetectionRuleSummary[] }) {
  const narrowColumns: TableColumn<DatadogDetectionRuleSummary>[] = [{
    key: "rule",
    header: "Detection rule",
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
      header: "Rule",
      width: proportional(1.8, { minWidth: 0 }),
      renderCell: (item) => <Text weight="semibold"><BreakAtSeparators value={item.name} /></Text>,
    },
    {
      key: "source",
      header: "Source",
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
      header: "Highest severity",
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
      aria-label="Datadog detection rules"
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
    ? "Not read"
    : assessment.requiredRetentionDays !== null
      ? `${assessment.indexesMeetingRetention} of ${assessment.indexesTotal} meeting retention`
      : countLabel(assessment.indexesTotal, "index observed", "indexes observed");

  const archiveCountTotal = assessment
    ? assessment.workingArchives + assessment.failingArchives + assessment.unknownArchives
    : 0;

  const archiveSummary = !assessment || !archivesReadable
    ? "Not read"
    : archiveCountTotal === 0
      ? "None configured"
      : `${assessment.workingArchives} of ${archiveCountTotal} working`;

  const detectionSummary = !assessment || (!securityRulesReadable && !monitorsReadable)
    ? "Not read"
    : securityRulesDecided && monitorsReadable
      ? countLabel(assessment.enabledDetectionRulesTotal, "rule", "rules")
      : `${countLabel(assessment.enabledDetectionRulesTotal, "rule", "rules")} (partial)`;

  return (
    <Region
      title="Observed log posture"
      description="Log index retention, archive destinations, and active detection rules observed from Datadog in the latest run."
      actions={<ActionLink href={testHref(DATADOG_RULE_ID)} label="Test settings" />}
    >
      {showDetails && assessment && (
        <Facts placement="page" aria-label="Observed log posture summary">
          <MetadataListItem label="Log indexes">{indexRetentionSummary}</MetadataListItem>
          <MetadataListItem label="Working archives">{archiveSummary}</MetadataListItem>
          <MetadataListItem label="Active detection rules">{detectionSummary}</MetadataListItem>
        </Facts>
      )}

      {!showDetails || !assessment ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : (
        <>
          <Region
            level={3}
            title="Log indexes"
            meta={assessment.indexes.length > 0
              ? countLabel(assessment.indexes.length, "index", "indexes")
              : undefined}
            description="Effective retention is the greater of Standard Tier and Flex Logs total retention days."
          >
            {assessment.indexes.length > 0 ? (
              <LogIndexesTable indexes={assessment.indexes} />
            ) : !indexesReadable ? (
              <Text color="secondary">Log indexes could not be read in the latest run.</Text>
            ) : (
              <Text color="secondary">No Datadog log indexes were returned by the latest run.</Text>
            )}
          </Region>

          <Region
            level={3}
            title="Log archives"
            meta={assessment.archives.length > 0
              ? countLabel(assessment.archives.length, "archive", "archives")
              : undefined}
            description="Configured external archive destinations and their reported delivery health state."
          >
            {assessment.archives.length > 0 ? (
              <LogArchivesTable archives={assessment.archives} />
            ) : !archivesReadable ? (
              <Text color="secondary">Log archives could not be read in the latest run.</Text>
            ) : (
              <Text color="secondary">No Datadog log archives are configured.</Text>
            )}
          </Region>

          <Region
            level={3}
            title="Detection rules and alert monitors"
            meta={securityRulesDecided && monitorsReadable
              ? countLabel(assessment.enabledDetectionRulesTotal, "active rule", "active rules")
              : undefined}
            description="Enabled Cloud SIEM security detection rules and active log, audit, or event alert monitors."
          >
            {(securityRulesDecided || monitorsReadable || assessment.detectionRules.length > 0) && (
              <Facts placement="page" aria-label="Detection rule breakdown">
                <MetadataListItem label="Cloud SIEM rules">
                  {securityRulesNotLicensed
                    ? "Not enabled on plan"
                    : securityRulesReadable
                      ? `${assessment.enabledSecurityRules} enabled`
                      : "Not read"}
                </MetadataListItem>
                <MetadataListItem label="Log, audit, and event monitors">
                  {monitorsReadable ? `${assessment.activeLogMonitors} active` : "Not read"}
                </MetadataListItem>
                <MetadataListItem label="All active monitors">
                  {monitorsReadable ? String(assessment.activeMonitorsTotal) : "Not read"}
                </MetadataListItem>
                <MetadataListItem label="Severities">
                  {severitySummary(assessment.severityCounts)}
                </MetadataListItem>
              </Facts>
            )}
            {assessment.detectionRules.length > 0 ? (
              <DetectionRulesTable rules={assessment.detectionRules} />
            ) : !securityRulesDecided && !monitorsReadable ? (
              <Text color="secondary">Detection rules and monitors could not be read in the latest run.</Text>
            ) : securityRulesNotLicensed && !monitorsReadable ? (
              <Text color="secondary">
                Cloud SIEM is not enabled on this Datadog plan, and monitors could not be read in the latest run.
              </Text>
            ) : !securityRulesDecided || !monitorsReadable ? (
              <Text color="secondary">
                No enabled detection rules were read from the available endpoint; the other detection endpoint could not
                be read in the latest run.
              </Text>
            ) : securityRulesNotLicensed ? (
              <Text color="secondary">
                Cloud SIEM is not enabled on this Datadog plan, and no active log, audit, or event alert monitors were
                found.
              </Text>
            ) : (
              <Text color="secondary">
                No enabled Cloud SIEM detection rules or active log, audit, or event alert monitors were found.
              </Text>
            )}
          </Region>

          {(assessment.sourcesWithoutRetention.length > 0 || assessment.sourcesWithoutArchive.length > 0) && (
            <Region
              level={3}
              title="Sources without retention or archive"
              description="Datadog log sources that lacked configured retention or a working log archive in the latest run."
            >
              <Rows aria-label="Sources without retention or archive">
                {assessment.sourcesWithoutRetention.map((source) => (
                  <ListItem
                    key={`retention:${source}`}
                    label={<BreakAtSeparators value={source} />}
                    description={<Text color="secondary">No log retention configured</Text>}
                  />
                ))}
                {assessment.sourcesWithoutArchive.map((source) => (
                  <ListItem
                    key={`archive:${source}`}
                    label={<BreakAtSeparators value={source} />}
                    description={<Text color="secondary">No working log archive covers this source</Text>}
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
