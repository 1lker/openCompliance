import { connectorCount, connectorText, severityName } from "../connectors/connectorText";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { TestResultCell } from "../ui/status/TestResultCell";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { testRecordHref } from "../test-catalog/route";
import type { CoverageReason } from "../test-catalog/transport";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  Facts,
  InlineFacts,
  InlineRow,
  MachineText,
  Region,
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH,  type CheckResult } from "../ui/status/CheckResultBadge";
import {  type Coverage } from "../ui/status/CoverageText";
import { LifecycleText, type LifecycleState } from "../ui/status/LifecycleText";
import { views } from "../workspace-nav";
import {
  MONITORED_RULE_ID,
  SLA_RULE_ID,
  type SnykFindingSummary,
  type SnykIgnoredIssue,
  type SnykMonitoredAssessment,
  type SnykParametersView,
  type SnykPermission,
  type SnykRepositoryStatus,
  type SnykScopeSource,
  type SnykSlaAssessment,
  type VulnerabilityFeedSyncSummary,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";

export type SnykTestRow = {
  ruleId: string;
  title: string;
  summary: string | null;
  result: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

type FindingRow = {
  rowKey: string;
  title: string;
  severity: string;
  repository: string;
  projectLabel: string | null;
  createdAt: string;
  ageDays: number | null;
  deadlineDays: number | null;
  fixAvailable: boolean;
  ignoredInSnyk: boolean;
  status: LifecycleState<"snyk_finding">;
  triageRecord: boolean;
};

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function daysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2", { count: days, amount: connectorCount(days) });
}

function severityLabel(severity: string): string {
  const lower = severity.trim().toLowerCase();
  if (!lower) return connectorText("providers.common.unknown");
  return severityName(lower);
}

function scopeSourceText(source: SnykScopeSource): string {
  switch (source) {
    case "parameter":
      return connectorText("providers.snyk.selectedInTestSettings");
    case "scm_connectors":
      return connectorText("providers.snyk.connectedCodeHosts");
    case "snyk_targets":
      return connectorText("providers.snyk.repositoriesFoundInSnyk");
  }
}

function formatProjectLabel(repository: string, projectName: string): string | null {
  const trimmed = projectName.trim();
  if (!trimmed) return null;
  const repo = repository.trim();
  if (repo && trimmed.toLowerCase() === repo.toLowerCase()) return null;
  const prefix = `${repo}:`;
  if (repo && trimmed.toLowerCase().startsWith(prefix.toLowerCase())) {
    const suffix = trimmed.slice(prefix.length).trim();
    return suffix || null;
  }
  return trimmed;
}

function projectCountItems(repo: SnykRepositoryStatus, listingUnavailable: boolean): string[] {
  if (repo.activeProjects > 0) {
    const active = connectorText("providers.snyk.activeProjects", { count: repo.activeProjects, amount: connectorCount(repo.activeProjects) });
    return repo.inactiveProjects > 0 ? [active, connectorText("providers.snyk.inactive", { v0: repo.inactiveProjects })] : [active];
  }
  if (repo.inactiveProjects > 0) {
    return [connectorText("providers.snyk.inactiveProjects", { count: repo.inactiveProjects, amount: connectorCount(repo.inactiveProjects) })];
  }
  return [listingUnavailable ? connectorText("providers.snyk.projectStatusNotAvailable") : connectorText("providers.snyk.noActiveProjects")];
}

function staleProjectsText(repo: SnykRepositoryStatus): string | null {
  if (repo.standing !== "stale_scan" || repo.staleProjects.length === 0) return null;
  const labels = repo.staleProjects
    .map((name) => formatProjectLabel(repo.displayName, name) ?? name.trim())
    .filter((label) => label.length > 0);
  if (labels.length === 0) return null;
  return connectorText("providers.snyk.stale2", { v0: labels.join(", ") });
}

function repositoryFindingsItems(repo: SnykRepositoryStatus): string[] {
  const parts: string[] = [];
  if (repo.openCritical > 0) parts.push(connectorText("providers.snyk.critical2", { v0: connectorCount(repo.openCritical) }));
  if (repo.openHigh > 0) parts.push(connectorText("providers.snyk.high", { v0: connectorCount(repo.openHigh) }));
  if (repo.openMedium > 0) parts.push(connectorText("providers.snyk.medium", { v0: connectorCount(repo.openMedium) }));
  if (repo.openLow > 0) parts.push(connectorText("providers.snyk.low", { v0: connectorCount(repo.openLow) }));
  if (repo.ignoredCount > 0) parts.push(connectorText("providers.snyk.ignored", { v0: connectorCount(repo.ignoredCount) }));
  return parts;
}

function repositoryFindingsText(repo: SnykRepositoryStatus): string | null {
  const parts = repositoryFindingsItems(repo);
  return parts.length > 0 ? parts.join(" · ") : null;
}

export function syncSummaryText(sync: VulnerabilityFeedSyncSummary): string {
  const parts: string[] = [];
  if (sync.createdCount > 0) parts.push(connectorText("providers.snyk.added", { v0: connectorCount(sync.createdCount) }));
  if (sync.updatedCount > 0) parts.push(connectorText("providers.snyk.updated", { v0: connectorCount(sync.updatedCount) }));
  if (sync.closedAsFixedCount > 0) parts.push(connectorText("providers.snyk.closed", { v0: connectorCount(sync.closedAsFixedCount) }));
  if (parts.length === 0) return sync.unchangedCount > 0 ? connectorText("providers.snyk.unchanged", { v0: connectorCount(sync.unchangedCount) }) : connectorText("providers.snyk.upToDate");
  return parts.join(" · ");
}

/** Whether `scan_window_days` was unset during an assessment. */
export function hasUnsetScanWindow(assessment: { missingParameters: readonly string[] }): boolean {
  return assessment.missingParameters.includes("scan_window_days");
}

/** Whether open critical/high findings could not be judged because a remediation deadline parameter is unset. */
export function hasUnsetDeadlines(sla: SnykSlaAssessment): boolean {
  return sla.missingParameters.includes("critical_days")
    || sla.missingParameters.includes("high_days")
    || sla.openFindings.some((finding) => finding.deadlineDays === null);
}

/** Whether at least one in-scope repository lacked a recent active Snyk scan during the SLA check. */
export function isScanCoverageIncompleteForSla(sla: SnykSlaAssessment): boolean {
  return sla.inScopeRepositories > 0 && sla.monitoredRecentRepositories < sla.inScopeRepositories;
}

/**
 * Whether repository monitoring collection could not establish the repository list
 * (preventing vacuous "0 of 0" counts or "No repositories in scope" copy on unreadable runs).
 */
export function isRepositoriesUnreadable(monitored: SnykMonitoredAssessment | null): boolean {
  return monitored !== null
    && (monitored.coverage === "unknown"
      || (!hasCompleteCollection(monitored) && monitored.inScopeRepositories === 0));
}

/**
 * Whether open findings collection could not establish a clean empty finding list
 * (e.g. when `/issues` lacked `org.project.snapshot.read` or hit a rate limit / pagination gap).
 */
function isFindingsUnreadable(sla: SnykSlaAssessment | null): boolean {
  if (sla === null) return false;
  if (sla.coverage === "unknown") return true;
  return !hasCompleteCollection(sla) && sla.openFindings.length === 0 && sla.ignoredIssues.length === 0;
}

function sameStringList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((value, index) => value === b[index]);
}

/** The two shipped Snyk checks with results, coverage reasons, and check links. */
export function SnykTestsTable({ rows, running }: { rows: readonly SnykTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  // Why the result is short of decided, under the test's title (one chip in the result column).
  const reasonLine = (row: SnykTestRow) => {
    const reason = row.coverageReasons.length > 0 ? reasonText(row.coverageReasons, row.unsetSettings) : undefined;
    return reason ? <Text type="supporting" color="secondary">{reason}</Text> : null;
  };

  const resultCell = (row: SnykTestRow) => (
    <TestResultCell result={row.result} coverage={row.coverage} />
  );

  const checkedTime = (row: SnykTestRow) => (
    row.checkedAt
      ? <DateText value={row.checkedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: SnykTestRow) => (
    row.checkedAt ? (
      (row.checkId ? <TextLink href={evidenceHref(row.checkId)}><DateText value={row.checkedAt} withTime /><VisuallyHidden>{` · ${t("providers.common.openCheck")}`}</VisuallyHidden></TextLink> : <DateText value={row.checkedAt} withTime />)
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );

  const narrowColumns: TableColumn<SnykTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {reasonLine(row)}
          {(row.summary || time) && <InlineFacts items={[row.summary, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<SnykTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {reasonLine(row)}
          {row.summary && <Text type="supporting" color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.snyk.snykTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function RepositoriesTable({
  repositories,
  monitoredIncomplete,
  findingsIncomplete,
}: {
  repositories: readonly SnykRepositoryStatus[];
  monitoredIncomplete: boolean;
  findingsIncomplete: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const isRowUnreadable = (item: SnykRepositoryStatus) =>
    item.standing === "not_decided" && (monitoredIncomplete || item.targetIds.length === 0);
  const standingCell = (item: SnykRepositoryStatus) => (
    <LifecycleText kind="snyk_repository" state={item.standing} />
  );
  const lastScanCell = (item: SnykRepositoryStatus) => {
    if (item.lastScannedAt) return <DateText value={item.lastScannedAt} withTime />;
    if (isRowUnreadable(item)) return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    return <Text color="secondary">{item.activeProjects > 0 ? t("providers.common.missing") : t("providers.common.never")}</Text>;
  };
  const findingsCell = (item: SnykRepositoryStatus) => {
    const summary = repositoryFindingsText(item);
    if (summary !== null) return <Text>{summary}</Text>;
    const unavailable = findingsIncomplete || isRowUnreadable(item);
    return <Text color="secondary">{unavailable ? t("providers.common.notAvailable") : t("providers.common.none")}</Text>;
  };

  const narrowColumns: TableColumn<SnykRepositoryStatus>[] = [{
    key: "canonicalKey",
    header: t("providers.snyk.repository"),
    width: proportional(1),
    renderCell: (item) => {
      const rowUnreadable = isRowUnreadable(item);
      const findingsUnavailable = findingsIncomplete || rowUnreadable;
      const scanLabel = item.lastScannedAt
        ? <>{t("providers.snyk.scanned")} <DateText value={item.lastScannedAt} withTime /></>
        : rowUnreadable
          ? t("providers.snyk.scanTimeNotAvailable")
          : item.activeProjects > 0
            ? t("providers.snyk.scanTimeMissing")
            : item.standing === "never_scanned"
              ? null
              : t("providers.snyk.noScanRecorded");
      const findingItems = repositoryFindingsItems(item);
      const findingsPart = findingItems.length > 0
        ? findingItems
        : findingsUnavailable
          ? [t("providers.snyk.findingsNotAvailable")]
          : [];
      return (
        <TightStack>
          <MachineText><BreakAtSeparators value={item.displayName} /></MachineText>
          <InlineFacts
            items={[
              ...projectCountItems(item, rowUnreadable),
              staleProjectsText(item),
              scanLabel,
              ...findingsPart,
            ]}
          />
          {standingCell(item)}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<SnykRepositoryStatus>[] = [
    {
      key: "canonicalKey",
      header: t("providers.snyk.repository"),
      width: proportional(1.8, { minWidth: 0 }),
      renderCell: (item) => (
        <TightStack>
          <MachineText><BreakAtSeparators value={item.displayName} /></MachineText>
          <InlineFacts
            items={[
              ...projectCountItems(item, isRowUnreadable(item)),
              staleProjectsText(item),
            ]}
          />
        </TightStack>
      ),
    },
    { key: "standing", header: t("providers.snyk.monitoring"), width: proportional(1, { minWidth: 0 }), renderCell: standingCell },
    { key: "lastScannedAt", header: t("providers.snyk.lastScan"), width: proportional(1.2, { minWidth: 0 }), renderCell: lastScanCell },
    { key: "findings", header: t("providers.snyk.openFindings"), width: proportional(1.1, { minWidth: 0 }), renderCell: findingsCell },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label={t("providers.snyk.snykScannedRepositories")}
      data={repositories}
      idKey="canonicalKey"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** In-scope repositories evaluated for active Snyk project coverage and scan freshness. */
export function SnykRepositoriesRegion({
  parameters,
  monitored,
  findingsIncomplete,
  hasRun,
  disconnected,
}: {
  parameters: SnykParametersView;
  monitored: SnykMonitoredAssessment | null;
  findingsIncomplete: boolean;
  hasRun: boolean;
  disconnected: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const unreadable = isRepositoriesUnreadable(monitored);
  const monitoredIncomplete = monitored !== null && !hasCompleteCollection(monitored);
  const overrideCount = parameters.inScopeRepositories.length;

  return (
    <Region
      title={t("providers.snyk.scannedRepositories")}
      actions={<ActionLink href={testRecordHref(MONITORED_RULE_ID, "settings")} label={t("providers.snyk.monitoringSettings")} />}
    >
      {!hasRun && (
        <Text as="p" color="secondary">
          {disconnected
            ? t("providers.snyk.noRunYetReconnectSnykToReadScanned")
            : t("providers.snyk.noRunYetChooseRunNowToRead6")}
        </Text>
      )}

      <Facts placement="page" aria-label={t("providers.snyk.repositoryMonitoringSettings")}>
        <MetadataListItem label={t("providers.snyk.scanFreshnessWindow")}>
          {daysText(parameters.scanWindowDays)}
        </MetadataListItem>
        <MetadataListItem label={t("providers.snyk.repositoryScope")}>
          {monitored && !unreadable
            ? scopeSourceText(monitored.scopeSource)
            : overrideCount > 0
              ? t("providers.snyk.configured", { v0: connectorCount(overrideCount) })
              : t("providers.snyk.automatic")}
        </MetadataListItem>
        {monitored && !unreadable && monitored.neverScanned > 0 && (
          <MetadataListItem label={t("providers.snyk.neverScanned")}>
            {String(monitored.neverScanned)}
          </MetadataListItem>
        )}
        {monitored && !unreadable && monitored.staleScan > 0 && (
          <MetadataListItem label={t("providers.snyk.staleScans")}>
            {String(monitored.staleScan)}
          </MetadataListItem>
        )}
      </Facts>

      {hasRun && monitored === null && (
        <Text as="p" color="secondary">
          {t("providers.snyk.noRepositoryDataWasReadInTheLatest")}
        </Text>
      )}

      {monitored && (
        unreadable ? (
          <Text as="p" color="secondary">
            {t("providers.snyk.repositoriesCouldNotBeReadCompletelyInThe")}
          </Text>
        ) : monitored.repositories.length > 0 ? (
          <>
            {monitoredIncomplete && (
              <Text as="p" color="secondary">
                {t("providers.snyk.someSnykRepositoryOrProjectListsDidNot")}
              </Text>
            )}
            <RepositoriesTable
              repositories={monitored.repositories}
              monitoredIncomplete={monitoredIncomplete}
              findingsIncomplete={findingsIncomplete}
            />
          </>
        ) : (
          <Text as="p" color="secondary">{t("providers.snyk.noRepositoriesInScopeInTheLatestRun")}</Text>
        )
      )}
    </Region>
  );
}

function buildFindingRows(openFindings: readonly SnykFindingSummary[], ignoredIssues: readonly SnykIgnoredIssue[]): FindingRow[] {
  const openRows: FindingRow[] = [...openFindings]
    .sort((a, b) => {
      if (a.overdue !== b.overdue) return a.overdue ? -1 : 1;
      const sevDiff = (SEVERITY_ORDER[a.severity.toLowerCase()] ?? 9) - (SEVERITY_ORDER[b.severity.toLowerCase()] ?? 9);
      if (sevDiff !== 0) return sevDiff;
      if (a.ageDays !== b.ageDays) return b.ageDays - a.ageDays;
      return a.title.localeCompare(b.title);
    })
    .map((item): FindingRow => ({
      rowKey: `open:${item.orgId}:${item.id}`,
      title: item.title,
      severity: item.severity,
      repository: item.repository,
      projectLabel: formatProjectLabel(item.repository, item.projectName),
      createdAt: item.createdAt,
      ageDays: item.ageDays,
      deadlineDays: item.deadlineDays,
      fixAvailable: item.fixAvailable,
      ignoredInSnyk: item.ignoredInSnyk,
      status: item.overdue ? "overdue" : item.deadlineDays === null ? "deadline_unset" : "within_deadline",
      triageRecord: false,
    }));

  const ignoredRows: FindingRow[] = [...ignoredIssues]
    .sort((a, b) => {
      const sevDiff = (SEVERITY_ORDER[a.severity.toLowerCase()] ?? 9) - (SEVERITY_ORDER[b.severity.toLowerCase()] ?? 9);
      if (sevDiff !== 0) return sevDiff;
      return a.title.localeCompare(b.title);
    })
    .map((item): FindingRow => ({
      rowKey: `ignored:${item.orgId}:${item.id}`,
      title: item.title,
      severity: item.severity,
      repository: item.repository,
      projectLabel: formatProjectLabel(item.repository, item.projectName),
      createdAt: item.createdAt,
      ageDays: null,
      deadlineDays: null,
      fixAvailable: false,
      ignoredInSnyk: true,
      status: item.disposition ?? "ignored",
      triageRecord: true,
    }));

  return [...openRows, ...ignoredRows];
}

function FindingsTable({ rows }: { rows: readonly FindingRow[] }) {
  const { t } = useTranslation("evidence-connectors");
  const statusCell = (row: FindingRow) => <LifecycleText kind="snyk_finding" state={row.status} />;

  const timelineCell = (row: FindingRow) => {
    if (row.triageRecord) {
      return (
        <TightStack>
          <Text>{t("providers.snyk.opened")} <DateText value={row.createdAt} /></Text>
          {row.status !== "ignored" && (
            <Text type="supporting" color="secondary">{t("providers.snyk.ignoredInSnyk")}</Text>
          )}
        </TightStack>
      );
    }
    return (
      <TightStack>
        <Text>{t("providers.snyk.open", { v0: daysText(row.ageDays) })}</Text>
        <InlineFacts
          items={[
            row.deadlineDays !== null ? t("providers.snyk.deadline2", { v0: daysText(row.deadlineDays) }) : t("providers.snyk.deadlineNotSet"),
            row.fixAvailable ? t("providers.snyk.fixAvailable") : null,
            row.ignoredInSnyk ? t("providers.snyk.ignoredInSnyk") : null,
          ]}
        />
      </TightStack>
    );
  };

  const narrowColumns: TableColumn<FindingRow>[] = [{
    key: "rowKey",
    header: t("providers.snyk.finding"),
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <Text weight="semibold">{row.title}</Text>
        <InlineFacts
          items={row.triageRecord ? [
            severityLabel(row.severity),
            <MachineText type="supporting" color="secondary"><BreakAtSeparators value={row.repository} /></MachineText>,
            row.projectLabel,
            <>{t("providers.snyk.opened")} <DateText value={row.createdAt} /></>,
            row.status !== "ignored" ? t("providers.snyk.ignoredInSnyk") : null,
          ] : [
            severityLabel(row.severity),
            <MachineText type="supporting" color="secondary"><BreakAtSeparators value={row.repository} /></MachineText>,
            row.projectLabel,
            t("providers.snyk.open", { v0: daysText(row.ageDays) }),
            row.deadlineDays !== null ? t("providers.snyk.deadline2", { v0: daysText(row.deadlineDays) }) : null,
            row.fixAvailable ? t("providers.snyk.fixAvailable") : null,
            row.ignoredInSnyk ? t("providers.snyk.ignoredInSnyk") : null,
          ]}
        />
        {statusCell(row)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<FindingRow>[] = [
    {
      key: "rowKey",
      header: t("providers.snyk.finding"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <Text weight="semibold">{row.title}</Text>
          <InlineFacts
            items={[
              <MachineText type="supporting" color="secondary"><BreakAtSeparators value={row.repository} /></MachineText>,
              row.projectLabel,
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "severity",
      header: t("providers.snyk.severity"),
      width: proportional(0.7, { minWidth: 0 }),
      renderCell: (row) => <Text>{severityLabel(row.severity)}</Text>,
    },
    {
      key: "timeline",
      header: t("providers.snyk.ageAndTriage"),
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: timelineCell,
    },
    {
      key: "status",
      header: t("providers.common.status"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: statusCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.snyk.snykFindingsAndTriage")}
      data={rows}
      idKey="rowKey"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** Open critical/high remediation status, ignored triage trail, and link to the vulnerabilities register. */
export function SnykFindingsRegion({
  parameters,
  sla,
  hasRun,
  disconnected,
}: {
  parameters: SnykParametersView;
  sla: SnykSlaAssessment | null;
  hasRun: boolean;
  disconnected: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const unreadable = isFindingsUnreadable(sla);
  const rows = sla && !unreadable ? buildFindingRows(sla.openFindings, sla.ignoredIssues) : [];
  const overdueCount = sla ? sla.overdueCritical + sla.overdueHigh : 0;
  const overdueSummary = sla && !unreadable
    ? overdueCount > 0
      ? [
        sla.overdueCritical > 0 ? t("providers.snyk.critical2", { v0: connectorCount(sla.overdueCritical) }) : null,
        sla.overdueHigh > 0 ? t("providers.snyk.high", { v0: connectorCount(sla.overdueHigh) }) : null,
      ].filter(Boolean).join(" · ")
      : sla.inScopeRepositories === 0
        ? null
        : hasUnsetDeadlines(sla)
          ? t("providers.snyk.deadlineNotSet")
          : (!hasCompleteCollection(sla) || isScanCoverageIncompleteForSla(sla) || hasUnsetScanWindow(sla) || sla.outcome !== "passed")
            ? t("providers.common.notEvaluated")
            : t("providers.common.none")
    : null;
  const showSlaScanWindow = parameters.slaScanWindowDays !== parameters.scanWindowDays;
  const hasDistinctSlaScope = parameters.slaInScopeRepositories.length > 0
    && !sameStringList(parameters.slaInScopeRepositories, parameters.inScopeRepositories);

  return (
    <Region
      title={t("providers.snyk.findingsAndTriage")}
      actions={(
        <>
          <ActionLink href={testRecordHref(SLA_RULE_ID, "settings")} label={t("providers.snyk.deadlineSettings")} />
          <ActionLink href={views.vulnerabilities.href} label={t("providers.snyk.openVulnerabilitiesRegister")} />
        </>
      )}
    >
      {!hasRun && (
        <Text as="p" color="secondary">
          {disconnected
            ? t("providers.snyk.noRunYetReconnectSnykToInspectFindings")
            : t("providers.snyk.noRunYetChooseRunNowToRead7")}
        </Text>
      )}

      <Facts placement="page" aria-label={t("providers.snyk.findingsAndRemediationSettings")}>
        <MetadataListItem label={t("providers.snyk.criticalDeadline")}>
          {daysText(parameters.criticalDays)}
        </MetadataListItem>
        <MetadataListItem label={t("providers.snyk.highDeadline")}>
          {daysText(parameters.highDays)}
        </MetadataListItem>
        {showSlaScanWindow && (
          <MetadataListItem label={t("providers.snyk.scanFreshnessWindow")}>
            {daysText(parameters.slaScanWindowDays)}
          </MetadataListItem>
        )}
        {overdueSummary !== null && (
          <MetadataListItem label={t("providers.snyk.overdue")}>
            {overdueSummary}
          </MetadataListItem>
        )}
        {sla && !unreadable && (sla.inScopeRepositories > 0 || sla.ignoredCount > 0) && (
          <MetadataListItem label={t("providers.snyk.ignoredInSnyk")}>
            {String(sla.ignoredCount)}
          </MetadataListItem>
        )}
      </Facts>

      {hasDistinctSlaScope && (
        <Text as="p" color="secondary">
          {t("providers.snyk.deadlineSettingsUseASeparateListOfIn", { v0: parameters.slaInScopeRepositories.length })}
        </Text>
      )}

      {hasRun && sla === null && (
        <Text as="p" color="secondary">
          {t("providers.snyk.noFindingDataWasReadInTheLatest")}
        </Text>
      )}

      {sla && (
        unreadable ? (
          <Text as="p" color="secondary">
            {t("providers.snyk.openFindingsCouldNotBeReadCompletelyIn")}
          </Text>
        ) : rows.length > 0 ? (
          <>
            {!hasCompleteCollection(sla) && (
              <Text as="p" color="secondary">
                {t("providers.snyk.someSnykListsDidNotFinishLoadingFindings")}
              </Text>
            )}
            <FindingsTable rows={rows} />
          </>
        ) : sla.inScopeRepositories === 0 ? (
          <Text as="p" color="secondary">{t("providers.snyk.noRepositoriesInScopeInTheLatestRun")}</Text>
        ) : hasUnsetScanWindow(sla) ? (
          <Text as="p" color="secondary">
            {t("providers.snyk.openFindingsCouldNotBeVerifiedBecauseScan")}
          </Text>
        ) : isScanCoverageIncompleteForSla(sla) || sla.outcome !== "passed" ? (
          <Text as="p" color="secondary">
            {t("providers.snyk.openFindingsCouldNotBeVerifiedBecauseOne")}
          </Text>
        ) : (
          <Text as="p" color="secondary">{t("providers.snyk.noOpenCriticalOrHighFindingsOrIgnored")}</Text>
        )
      )}
    </Region>
  );
}

const accessDescriptionText = () => connectorText("providers.snyk.readOnlySnykEnterprisePermissionsCheckedOnEach");

function splitPermissionLabel(permission: string): { name: string; code: string | null } {
  const trimmed = permission.trim();
  const match = /^(.*\S)\s+\(([^()]+)\)$/.exec(trimmed);
  if (!match) return { name: trimmed, code: null };
  return { name: match[1]!, code: match[2]! };
}

function renderPermissionLabel(permission: string) {
  const { name, code } = splitPermissionLabel(permission);
  if (!code) {
    return /\s/.test(name)
      ? <Text as="span">{name}</Text>
      : <MachineText as="span"><BreakAtSeparators value={name} /></MachineText>;
  }
  return (
    <InlineRow as="span">
      <Text as="span">{name}</Text>
      <MachineText as="span" color="secondary"><BreakAtSeparators value={code} /></MachineText>
    </InlineRow>
  );
}

/** Narrow read-only Snyk permissions and whether the latest run held each one. */
export function SnykAccessRegion({ permissions }: {
  permissions: readonly SnykPermission[];
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  return (
    <Region
      title={t("providers.common.access")}
      meta={t("providers.common.permissions", { count: permissions.length, amount: connectorCount(permissions.length) })}
      description={accessDescriptionText()}
    >
      <Rows kind="settings" aria-label={t("providers.snyk.snykPermissions")}>
        {permissions.map((item) => {
          const status = (
            <LifecycleText
              kind="connector_scope"
              state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
            />
          );
          return (
            <ListItem
              key={item.permission}
              label={renderPermissionLabel(item.permission)}
              description={(
                <TightStack>
                  <Text color="secondary">{item.purpose}</Text>
                  {narrow && status}
                </TightStack>
              )}
              endContent={narrow ? undefined : status}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
