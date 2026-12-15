import { Link } from "@astryxdesign/core/Link";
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
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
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
  if (days === null) return "Not set";
  return days === 1 ? "1 day" : `${days} days`;
}

function severityLabel(severity: string): string {
  const lower = severity.trim().toLowerCase();
  if (!lower) return "Unknown";
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

function scopeSourceText(source: SnykScopeSource): string {
  switch (source) {
    case "parameter":
      return "Selected in test settings";
    case "scm_connectors":
      return "Connected code hosts";
    case "snyk_targets":
      return "Repositories found in Snyk";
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
    const active = repo.activeProjects === 1 ? "1 active project" : `${repo.activeProjects} active projects`;
    return repo.inactiveProjects > 0 ? [active, `${repo.inactiveProjects} inactive`] : [active];
  }
  if (repo.inactiveProjects > 0) {
    return [repo.inactiveProjects === 1 ? "1 inactive project" : `${repo.inactiveProjects} inactive projects`];
  }
  return [listingUnavailable ? "Project status not available" : "No active projects"];
}

function staleProjectsText(repo: SnykRepositoryStatus): string | null {
  if (repo.standing !== "stale_scan" || repo.staleProjects.length === 0) return null;
  const labels = repo.staleProjects
    .map((name) => formatProjectLabel(repo.displayName, name) ?? name.trim())
    .filter((label) => label.length > 0);
  if (labels.length === 0) return null;
  return `Stale: ${labels.join(", ")}`;
}

function repositoryFindingsItems(repo: SnykRepositoryStatus): string[] {
  const parts: string[] = [];
  if (repo.openCritical > 0) parts.push(`${repo.openCritical} critical`);
  if (repo.openHigh > 0) parts.push(`${repo.openHigh} high`);
  if (repo.openMedium > 0) parts.push(`${repo.openMedium} medium`);
  if (repo.openLow > 0) parts.push(`${repo.openLow} low`);
  if (repo.ignoredCount > 0) parts.push(`${repo.ignoredCount} ignored`);
  return parts;
}

function repositoryFindingsText(repo: SnykRepositoryStatus): string | null {
  const parts = repositoryFindingsItems(repo);
  return parts.length > 0 ? parts.join(" · ") : null;
}

export function syncSummaryText(sync: VulnerabilityFeedSyncSummary): string {
  const parts: string[] = [];
  if (sync.createdCount > 0) parts.push(`${sync.createdCount} added`);
  if (sync.updatedCount > 0) parts.push(`${sync.updatedCount} updated`);
  if (sync.closedAsFixedCount > 0) parts.push(`${sync.closedAsFixedCount} closed`);
  if (parts.length === 0) return sync.unchangedCount > 0 ? `${sync.unchangedCount} unchanged` : "Up to date";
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
  const resultCell = (row: SnykTestRow) => (
    <TightStack>
      <CheckResultBadge result={row.result} />
      {row.coverage && (
        <CoverageText
          coverage={row.coverage}
          detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons, row.unsetSettings) : undefined}
        />
      )}
    </TightStack>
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
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );

  const narrowColumns: TableColumn<SnykTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {(row.summary || time) && <InlineFacts items={[row.summary, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<SnykTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {row.summary && <Text type="supporting" color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Snyk tests"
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
  const isRowUnreadable = (item: SnykRepositoryStatus) =>
    item.standing === "not_decided" && (monitoredIncomplete || item.targetIds.length === 0);
  const standingCell = (item: SnykRepositoryStatus) => (
    <LifecycleText kind="snyk_repository" state={item.standing} />
  );
  const lastScanCell = (item: SnykRepositoryStatus) => {
    if (item.lastScannedAt) return <DateText value={item.lastScannedAt} withTime />;
    if (isRowUnreadable(item)) return <Text color="secondary">Not available</Text>;
    return <Text color="secondary">{item.activeProjects > 0 ? "Missing" : "Never"}</Text>;
  };
  const findingsCell = (item: SnykRepositoryStatus) => {
    const summary = repositoryFindingsText(item);
    if (summary !== null) return <Text>{summary}</Text>;
    const unavailable = findingsIncomplete || isRowUnreadable(item);
    return <Text color="secondary">{unavailable ? "Not available" : "None"}</Text>;
  };

  const narrowColumns: TableColumn<SnykRepositoryStatus>[] = [{
    key: "canonicalKey",
    header: "Repository",
    width: proportional(1),
    renderCell: (item) => {
      const rowUnreadable = isRowUnreadable(item);
      const findingsUnavailable = findingsIncomplete || rowUnreadable;
      const scanLabel = item.lastScannedAt
        ? <>Scanned <DateText value={item.lastScannedAt} withTime /></>
        : rowUnreadable
          ? "Scan time not available"
          : item.activeProjects > 0
            ? "Scan time missing"
            : item.standing === "never_scanned"
              ? null
              : "No scan recorded";
      const findingItems = repositoryFindingsItems(item);
      const findingsPart = findingItems.length > 0
        ? findingItems
        : findingsUnavailable
          ? ["Findings not available"]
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
      header: "Repository",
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
    { key: "standing", header: "Monitoring", width: proportional(1, { minWidth: 0 }), renderCell: standingCell },
    { key: "lastScannedAt", header: "Last scan", width: proportional(1.2, { minWidth: 0 }), renderCell: lastScanCell },
    { key: "findings", header: "Open findings", width: proportional(1.1, { minWidth: 0 }), renderCell: findingsCell },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="Snyk scanned repositories"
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
  const unreadable = isRepositoriesUnreadable(monitored);
  const monitoredIncomplete = monitored !== null && !hasCompleteCollection(monitored);
  const overrideCount = parameters.inScopeRepositories.length;

  return (
    <Region
      title="Scanned repositories"
      actions={<ActionLink href={testRecordHref(MONITORED_RULE_ID, "settings")} label="Monitoring settings" />}
    >
      {!hasRun && (
        <Text as="p" color="secondary">
          {disconnected
            ? "No run yet. Reconnect Snyk to read scanned repositories."
            : "No run yet. Choose Run now to read scanned repositories from Snyk."}
        </Text>
      )}

      <Facts placement="page" aria-label="Repository monitoring settings">
        <MetadataListItem label="Scan freshness window">
          {daysText(parameters.scanWindowDays)}
        </MetadataListItem>
        <MetadataListItem label="Repository scope">
          {monitored && !unreadable
            ? scopeSourceText(monitored.scopeSource)
            : overrideCount > 0
              ? `${overrideCount} configured`
              : "Automatic"}
        </MetadataListItem>
        {monitored && !unreadable && monitored.neverScanned > 0 && (
          <MetadataListItem label="Never scanned">
            {String(monitored.neverScanned)}
          </MetadataListItem>
        )}
        {monitored && !unreadable && monitored.staleScan > 0 && (
          <MetadataListItem label="Stale scans">
            {String(monitored.staleScan)}
          </MetadataListItem>
        )}
      </Facts>

      {hasRun && monitored === null && (
        <Text as="p" color="secondary">
          No repository data was read in the latest run. Resolve the connection error above and run again.
        </Text>
      )}

      {monitored && (
        unreadable ? (
          <Text as="p" color="secondary">
            Repositories could not be read completely in the latest run.
          </Text>
        ) : monitored.repositories.length > 0 ? (
          <>
            {monitoredIncomplete && (
              <Text as="p" color="secondary">
                Some Snyk repository or project lists did not finish loading; unverified repositories remain not decided.
              </Text>
            )}
            <RepositoriesTable
              repositories={monitored.repositories}
              monitoredIncomplete={monitoredIncomplete}
              findingsIncomplete={findingsIncomplete}
            />
          </>
        ) : (
          <Text as="p" color="secondary">No repositories in scope in the latest run.</Text>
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
  const statusCell = (row: FindingRow) => <LifecycleText kind="snyk_finding" state={row.status} />;

  const timelineCell = (row: FindingRow) => {
    if (row.triageRecord) {
      return (
        <TightStack>
          <Text>Opened <DateText value={row.createdAt} /></Text>
          {row.status !== "ignored" && (
            <Text type="supporting" color="secondary">Ignored in Snyk</Text>
          )}
        </TightStack>
      );
    }
    return (
      <TightStack>
        <Text>{`${daysText(row.ageDays)} open`}</Text>
        <InlineFacts
          items={[
            row.deadlineDays !== null ? `${daysText(row.deadlineDays)} deadline` : "Deadline not set",
            row.fixAvailable ? "Fix available" : null,
            row.ignoredInSnyk ? "Ignored in Snyk" : null,
          ]}
        />
      </TightStack>
    );
  };

  const narrowColumns: TableColumn<FindingRow>[] = [{
    key: "rowKey",
    header: "Finding",
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <Text weight="semibold">{row.title}</Text>
        <InlineFacts
          items={row.triageRecord ? [
            severityLabel(row.severity),
            <MachineText type="supporting" color="secondary"><BreakAtSeparators value={row.repository} /></MachineText>,
            row.projectLabel,
            <>Opened <DateText value={row.createdAt} /></>,
            row.status !== "ignored" ? "Ignored in Snyk" : null,
          ] : [
            severityLabel(row.severity),
            <MachineText type="supporting" color="secondary"><BreakAtSeparators value={row.repository} /></MachineText>,
            row.projectLabel,
            `${daysText(row.ageDays)} open`,
            row.deadlineDays !== null ? `${daysText(row.deadlineDays)} deadline` : null,
            row.fixAvailable ? "Fix available" : null,
            row.ignoredInSnyk ? "Ignored in Snyk" : null,
          ]}
        />
        {statusCell(row)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<FindingRow>[] = [
    {
      key: "rowKey",
      header: "Finding",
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
      header: "Severity",
      width: proportional(0.7, { minWidth: 0 }),
      renderCell: (row) => <Text>{severityLabel(row.severity)}</Text>,
    },
    {
      key: "timeline",
      header: "Age and triage",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: timelineCell,
    },
    {
      key: "status",
      header: "Status",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: statusCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Snyk findings and triage"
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
  const unreadable = isFindingsUnreadable(sla);
  const rows = sla && !unreadable ? buildFindingRows(sla.openFindings, sla.ignoredIssues) : [];
  const overdueCount = sla ? sla.overdueCritical + sla.overdueHigh : 0;
  const overdueSummary = sla && !unreadable
    ? overdueCount > 0
      ? [
        sla.overdueCritical > 0 ? `${sla.overdueCritical} critical` : null,
        sla.overdueHigh > 0 ? `${sla.overdueHigh} high` : null,
      ].filter(Boolean).join(" · ")
      : sla.inScopeRepositories === 0
        ? null
        : hasUnsetDeadlines(sla)
          ? "Deadline not set"
          : (!hasCompleteCollection(sla) || isScanCoverageIncompleteForSla(sla) || hasUnsetScanWindow(sla) || sla.outcome !== "passed")
            ? "Not evaluated"
            : "None"
    : null;
  const showSlaScanWindow = parameters.slaScanWindowDays !== parameters.scanWindowDays;
  const hasDistinctSlaScope = parameters.slaInScopeRepositories.length > 0
    && !sameStringList(parameters.slaInScopeRepositories, parameters.inScopeRepositories);

  return (
    <Region
      title="Findings and triage"
      actions={(
        <>
          <Link href={testRecordHref(SLA_RULE_ID, "settings")} hasUnderline>Deadline settings</Link>
          <Link href={views.vulnerabilities.href} hasUnderline>Open vulnerabilities register</Link>
        </>
      )}
    >
      {!hasRun && (
        <Text as="p" color="secondary">
          {disconnected
            ? "No run yet. Reconnect Snyk to inspect findings and sync them to the vulnerabilities register."
            : "No run yet. Choose Run now to read open Snyk findings and sync them to the vulnerabilities register."}
        </Text>
      )}

      <Facts placement="page" aria-label="Findings and remediation settings">
        <MetadataListItem label="Critical deadline">
          {daysText(parameters.criticalDays)}
        </MetadataListItem>
        <MetadataListItem label="High deadline">
          {daysText(parameters.highDays)}
        </MetadataListItem>
        {showSlaScanWindow && (
          <MetadataListItem label="Scan freshness window">
            {daysText(parameters.slaScanWindowDays)}
          </MetadataListItem>
        )}
        {overdueSummary !== null && (
          <MetadataListItem label="Overdue">
            {overdueSummary}
          </MetadataListItem>
        )}
        {sla && !unreadable && (sla.inScopeRepositories > 0 || sla.ignoredCount > 0) && (
          <MetadataListItem label="Ignored in Snyk">
            {String(sla.ignoredCount)}
          </MetadataListItem>
        )}
      </Facts>

      {hasDistinctSlaScope && (
        <Text as="p" color="secondary">
          {`Deadline settings use a separate list of in-scope repositories (${parameters.slaInScopeRepositories.length} configured).`}
        </Text>
      )}

      {hasRun && sla === null && (
        <Text as="p" color="secondary">
          No finding data was read in the latest run. Resolve the connection error above and run again.
        </Text>
      )}

      {sla && (
        unreadable ? (
          <Text as="p" color="secondary">
            Open findings could not be read completely in the latest run.
          </Text>
        ) : rows.length > 0 ? (
          <>
            {!hasCompleteCollection(sla) && (
              <Text as="p" color="secondary">
                Some Snyk lists did not finish loading; findings read so far are shown below, and incomplete coverage stays insufficient evidence.
              </Text>
            )}
            <FindingsTable rows={rows} />
          </>
        ) : sla.inScopeRepositories === 0 ? (
          <Text as="p" color="secondary">No repositories in scope in the latest run.</Text>
        ) : hasUnsetScanWindow(sla) ? (
          <Text as="p" color="secondary">
            Open findings could not be verified because Scan freshness window is not set in Deadline settings.
          </Text>
        ) : isScanCoverageIncompleteForSla(sla) || sla.outcome !== "passed" ? (
          <Text as="p" color="secondary">
            Open findings could not be verified because one or more in-scope repositories lack a recent active Snyk scan.
          </Text>
        ) : (
          <Text as="p" color="secondary">No open critical or high findings or ignored issues in scope in the latest run.</Text>
        )
      )}
    </Region>
  );
}

const ACCESS_DESCRIPTION = "Read-only Snyk Enterprise permissions checked on each run.";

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
  const narrow = useIsNarrow();
  return (
    <Region
      title="Access"
      meta={permissions.length === 1 ? "1 permission" : `${permissions.length} permissions`}
      description={ACCESS_DESCRIPTION}
    >
      <Rows kind="settings" aria-label="Snyk permissions">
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
