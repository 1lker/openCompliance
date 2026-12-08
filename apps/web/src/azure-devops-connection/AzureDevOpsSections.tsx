import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type ReactNode } from "react";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { originText, type TestSetting } from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import {
  Actions,
  ContentStack,
  InlineRow,
  MachineText,
  Region,
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  distinctProjectCount,
  emergencySettingValueText,
  normalizeCheckResult,
  notCoveredReasonText,
  PR_VERDICT_LABELS,
  repoFullName,
  shortBranch,
  type AzureDevOpsTestRow,
} from "./model";
import type {
  AzureDevopsConnectionDetails,
  AzureDevopsNotCoveredRepository,
  AzureDevopsPrReceipt,
  AzureDevopsRepository,
  AzureDevopsScopePurpose,
} from "./transport";

function SupportingLine({ facts }: { facts: readonly (ReactNode | false | null | undefined)[] }) {
  const shown = facts.filter((fact): fact is ReactNode => Boolean(fact));
  if (shown.length === 0) return null;
  return (
    <Text type="supporting" color="secondary">
      {shown.map((fact, index) => (
        <Fragment key={index}>
          {index > 0 && " · "}
          {fact}
        </Fragment>
      ))}
    </Text>
  );
}

/**
 * The single page notice, most pressing first: a refresh failure keeping previous data on screen,
 * a disconnected connection, a failed run, or uncovered repositories.
 */
export function PageNotice({
  connection,
  failure,
  notCoveredCount,
  refreshFailure,
  canReconnect,
  onReconnect,
}: {
  connection: AzureDevopsConnectionDetails;
  failure: { title: string; description: string } | null;
  notCoveredCount: number;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
  canReconnect: boolean;
  onReconnect: () => void;
}) {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Azure DevOps data could not be refreshed"
        description={<>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Azure DevOps is disconnected"
        description="Scheduled runs are stopped and earlier results stay readable. Reconnect Azure DevOps to verify credentials and collect again."
        endContent={canReconnect ? <Button label="Reconnect" onClick={onReconnect} /> : undefined}
      />
    );
  }
  if (failure) {
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (notCoveredCount > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`${notCoveredCount} ${notCoveredCount === 1 ? "repository needs" : "repositories need"} a scope decision or branch`}
        description="Decide undecided repositories and set a production branch on every selected repository so coverage checks can pass."
      />
    );
  }
  return null;
}

/** All 11 Azure DevOps compliance tests, each linking to its test record and latest check. */
export function TestsTable({
  rows,
  running,
}: {
  rows: readonly AzureDevOpsTestRow[];
  running: boolean;
}) {
  const resultCell = (row: AzureDevOpsTestRow) => {
    if (row.result === "not_run") return <CheckResultBadge result="not_run" />;
    return (
      <TightStack>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.targetCount > 1 ? `${row.targetCount} targets` : undefined}
          />
        )}
      </TightStack>
    );
  };

  const checkedTime = (row: AzureDevOpsTestRow) => (
    row.finishedAt
      ? <DateText value={row.finishedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: AzureDevOpsTestRow) => (
    row.finishedAt ? (
      <TightStack>
        <DateText value={row.finishedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );

  const narrowColumns: TableColumn<AzureDevOpsTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<AzureDevOpsTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
    },
    {
      key: "result",
      header: "Result",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: resultCell,
    },
    {
      key: "checked",
      header: "Checked",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: checkedCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Azure DevOps tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** Discovered repositories grouped across projects, with scope decisions and production branch settings. */
export function RepositoriesSection({
  repositories,
  notCovered,
  canDecide,
  busy,
  onDecide,
}: {
  repositories: readonly AzureDevopsRepository[];
  notCovered: readonly AzureDevopsNotCoveredRepository[];
  canDecide: boolean;
  busy: boolean;
  onDecide: (repository: AzureDevopsRepository) => void;
}) {
  const notCoveredById = new Map(notCovered.map((item) => [item.repositoryId, item]));
  const projectCount = distinctProjectCount(repositories);
  const selectedCount = repositories.filter((repo) => repo.decision === "selected").length;

  const description = repositories.length === 0
    ? "Projects and repositories appear here after connecting or running Azure DevOps."
    : `${projectCount} ${projectCount === 1 ? "project" : "projects"} · ${repositories.length} ${repositories.length === 1 ? "repository" : "repositories"} discovered (${selectedCount} selected). Decide scope and production branches for each repository.`;

  const nameCell = (repo: AzureDevopsRepository) => {
    const flags: string[] = [];
    if (!repo.accessible) flags.push("No longer accessible");
    if (repo.isDisabled) flags.push("Disabled");
    if (repo.isInMaintenance) flags.push("In maintenance");
    if (repo.decidedName && repo.decidedName !== repo.name) flags.push(`Previously ${repo.decidedName}`);
    return (
      <TightStack>
        <MachineText>{repoFullName(repo)}</MachineText>
        <SupportingLine facts={flags} />
      </TightStack>
    );
  };

  const decisionCell = (repo: AzureDevopsRepository) => {
    const state = repo.decision === "selected" || repo.decision === "out_of_scope" ? repo.decision : "undecided";
    return (
      <TightStack>
        <LifecycleText kind="repository" state={state} />
        {repo.decision === "out_of_scope" && repo.outOfScopeReason && (
          <Text type="supporting" color="secondary">{repo.outOfScopeReason}</Text>
        )}
      </TightStack>
    );
  };

  const branchCell = (repo: AzureDevopsRepository) => {
    if (repo.decision === "out_of_scope") return <Text color="secondary">Not applicable</Text>;
    if (repo.productionBranch) return <MachineText>{shortBranch(repo.productionBranch)}</MachineText>;
    return <Text color="secondary">Not set yet</Text>;
  };

  const coverageCell = (repo: AzureDevopsRepository) => {
    const gap = notCoveredById.get(repo.repositoryId);
    if (gap) {
      return <CoverageText coverage="not_covered" detail={notCoveredReasonText(gap.reasons)} />;
    }
    if (repo.decision === "selected") {
      return <CoverageText coverage="covered" />;
    }
    return <Text type="supporting" color="secondary">Out of scope</Text>;
  };

  const rowMenu = (repo: AzureDevopsRepository) => (
    <MoreMenu
      label={`Repository actions for ${repoFullName(repo)}`}
      alignment="end"
      isDisabled={busy}
      items={[{
        label: repo.decision ? "Change decision" : "Decide repository",
        onClick: () => onDecide(repo),
      }]}
    />
  );

  const actionsColumn: TableColumn<AzureDevopsRepository> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    align: "end",
    renderCell: (repo) => <Actions align="end">{rowMenu(repo)}</Actions>,
  };

  const narrowColumns: TableColumn<AzureDevopsRepository>[] = [
    {
      key: "repository",
      header: "Repository",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (repo) => (
        <TightStack>
          {nameCell(repo)}
          <InlineRow>
            {decisionCell(repo)}
            {coverageCell(repo)}
          </InlineRow>
          {repo.decision !== "out_of_scope" && (
            <Text type="supporting" color="secondary">
              Branch: {repo.productionBranch ? shortBranch(repo.productionBranch) : "Not set yet"}
            </Text>
          )}
        </TightStack>
      ),
    },
    ...(canDecide ? [actionsColumn] : []),
  ];

  const columns: TableColumn<AzureDevopsRepository>[] = [
    { key: "repository", header: "Repository", width: proportional(1.5, { minWidth: 0 }), renderCell: nameCell },
    { key: "decision", header: "Decision", width: proportional(1.1, { minWidth: 0 }), renderCell: decisionCell },
    { key: "branch", header: "Production branch", width: proportional(1, { minWidth: 0 }), renderCell: branchCell },
    { key: "coverage", header: "Coverage", width: proportional(1.2, { minWidth: 0 }), renderCell: coverageCell },
    ...(canDecide ? [actionsColumn] : []),
  ];

  return (
    <Region title="Repositories" description={description}>
      {repositories.length === 0 ? (
        <EmptyState
          title="No repositories discovered yet"
          headingLevel={3}
          isCompact
          description="Run Azure DevOps to discover projects and repositories in this organisation."
        />
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Azure DevOps repositories"
          data={repositories}
          idKey="repositoryId"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
    </Region>
  );
}

function SettingOrigin({ setting }: { setting: TestSetting }) {
  if (setting.current.state === "unset") {
    return (
      <Text type="supporting" color="secondary">
        No default: set a value before labelled emergency pull requests can pass.
      </Text>
    );
  }
  const origin = originText(setting.current);
  if (setting.current.state === "operator" && setting.setBy) {
    return (
      <InlineRow>
        <Text type="supporting" color="secondary">{origin} ·</Text>
        <Person
          person={setting.setBy}
          inline
          secondary={setting.setAt ? <DateText value={setting.setAt} /> : undefined}
        />
      </InlineRow>
    );
  }
  return <Text type="supporting" color="secondary">{origin}</Text>;
}

type EmergencyPrRow = AzureDevopsPrReceipt & { rowId: string };

/**
 * Emergency-change settings (`emergency_label`, `retrospective_approval_days` — unset shown as
 * "Not set yet", never a default) plus retrospective approvals for emergency pull requests.
 */
export function EmergencyChangesSection({
  canReadSettings,
  canChangeSettings,
  settingsState,
  settings,
  settingsBusy,
  onRetrySettings,
  onEditSetting,
  onClearSetting,
  emergencyPrs,
  canRecordApproval,
  hasRepositories,
  onOpenApproval,
}: {
  canReadSettings: boolean;
  canChangeSettings: boolean;
  settingsState: "loading" | "error" | "ready";
  settings: readonly TestSetting[];
  settingsBusy: boolean;
  onRetrySettings: () => void;
  onEditSetting: (setting: TestSetting) => void;
  onClearSetting: (setting: TestSetting) => void;
  emergencyPrs: readonly AzureDevopsPrReceipt[];
  canRecordApproval: boolean;
  hasRepositories: boolean;
  onOpenApproval: (target?: { repositoryId?: string; pullRequestId?: number }) => void;
}) {
  function settingMenuItems(setting: TestSetting): DropdownMenuOption[] {
    const items: DropdownMenuOption[] = [{
      label: `Change ${setting.label.toLowerCase()}`,
      isDisabled: settingsBusy,
      onClick: () => onEditSetting(setting),
    }];
    if (setting.current.state === "operator") {
      items.push({
        label: "Clear setting",
        isDisabled: settingsBusy,
        onClick: () => onClearSetting(setting),
      });
    }
    return items;
  }

  const settingAbout = (setting: TestSetting) => (
    <TightStack>
      <Text weight="semibold">{setting.label}</Text>
      <Text type="supporting" color="secondary">{setting.description}</Text>
    </TightStack>
  );

  const settingValue = (setting: TestSetting) => (
    <TightStack>
      <Text>{emergencySettingValueText(setting)}</Text>
      <SettingOrigin setting={setting} />
    </TightStack>
  );

  const settingMenu = (setting: TestSetting) => (
    <MoreMenu
      label={`More actions for ${setting.label.toLowerCase()}`}
      alignment="end"
      items={settingMenuItems(setting)}
    />
  );

  const settingActionsColumn: TableColumn<TestSetting> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    align: "end",
    renderCell: (setting) => <Actions align="end">{settingMenu(setting)}</Actions>,
  };

  const settingNarrowColumns: TableColumn<TestSetting>[] = [
    {
      key: "key",
      header: "Setting",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (setting) => (
        <TightStack>
          {settingAbout(setting)}
          {settingValue(setting)}
        </TightStack>
      ),
    },
    ...(canChangeSettings ? [settingActionsColumn] : []),
  ];

  const settingColumns: TableColumn<TestSetting>[] = [
    { key: "label", header: "Setting", width: proportional(1.5, { minWidth: 0 }), renderCell: settingAbout },
    { key: "value", header: "Value", width: proportional(1.3, { minWidth: 0 }), renderCell: settingValue },
    ...(canChangeSettings ? [settingActionsColumn] : []),
  ];

  const prRows: EmergencyPrRow[] = emergencyPrs.map((receipt) => ({
    ...receipt,
    rowId: `${receipt.repositoryId}:${receipt.pullRequestId}`,
  }));

  const prTitle = (row: EmergencyPrRow) => (
    <TightStack>
      <Text weight="semibold">Pull request #{row.pullRequestId}</Text>
      <SupportingLine facts={[
        <MachineText key="repo" type="supporting">{row.repositoryName}</MachineText>,
        row.emergencyLabelMatched ? `Label: ${row.emergencyLabelMatched}` : null,
      ]} />
    </TightStack>
  );

  const prOutcome = (row: EmergencyPrRow) => (
    <TightStack>
      <CheckResultBadge result={normalizeCheckResult(row.outcome)} />
      <SupportingLine facts={[
        PR_VERDICT_LABELS[row.verdict],
        row.retrospectiveDeadline ? <>Deadline <DateText value={row.retrospectiveDeadline} withTime /></> : null,
      ]} />
    </TightStack>
  );

  const prApproval = (row: EmergencyPrRow) => {
    const approval = row.retrospectiveApproval;
    if (!approval) return <Text color="secondary">None recorded</Text>;
    const approverId = approval.approverAdoId?.trim();
    return (
      <TightStack>
        <DateText value={approval.approvedAt} withTime />
        <SupportingLine facts={[
          approverId
            ? <MachineText key="approver" type="supporting">{approverId}</MachineText>
            : "Approver recorded",
          approval.reason,
        ]} />
      </TightStack>
    );
  };

  const prMenu = (row: EmergencyPrRow) => (
    <MoreMenu
      label={`Retrospective approval actions for pull request #${row.pullRequestId}`}
      alignment="end"
      items={[{
        label: row.retrospectiveApproval ? "Replace retrospective approval" : "Record retrospective approval",
        onClick: () => onOpenApproval({ repositoryId: row.repositoryId, pullRequestId: row.pullRequestId }),
      }]}
    />
  );

  const prActionsColumn: TableColumn<EmergencyPrRow> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    align: "end",
    renderCell: (row) => <Actions align="end">{prMenu(row)}</Actions>,
  };

  const prNarrowColumns: TableColumn<EmergencyPrRow>[] = [
    {
      key: "rowId",
      header: "Pull request",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          {prTitle(row)}
          {prOutcome(row)}
          {prApproval(row)}
        </TightStack>
      ),
    },
    ...(canRecordApproval ? [prActionsColumn] : []),
  ];

  const prColumns: TableColumn<EmergencyPrRow>[] = [
    { key: "pr", header: "Pull request", width: proportional(1.2, { minWidth: 0 }), renderCell: prTitle },
    { key: "outcome", header: "Outcome", width: proportional(1.4, { minWidth: 0 }), renderCell: prOutcome },
    { key: "approval", header: "Retrospective approval", width: proportional(1.3, { minWidth: 0 }), renderCell: prApproval },
    ...(canRecordApproval ? [prActionsColumn] : []),
  ];

  const regionActions = canRecordApproval && hasRepositories ? (
    <Button
      label="Record retrospective approval"
      variant="secondary"
      onClick={() => onOpenApproval()}
    />
  ) : undefined;

  return (
    <Region
      title="Emergency changes"
      description="Emergency-change settings for completed pull requests and independent retrospective approvals recorded in Open Compliance."
      actions={regionActions}
    >
      <ContentStack>
        {!canReadSettings ? (
          <Text color="secondary">
            Emergency-change settings require test catalogue access. Ask an administrator or compliance manager to view or change them.
          </Text>
        ) : settingsState === "loading" ? (
          <RegionSkeleton label="Loading emergency-change settings" rows={2} />
        ) : settingsState === "error" ? (
          <Banner
            status="error"
            role="alert"
            title="Emergency-change settings could not be loaded"
            description="The emergency-change label and retrospective approval window could not be read from the test catalogue."
            endContent={<Button label="Retry" onClick={onRetrySettings} />}
          />
        ) : (
          <RegisterTable
            kind="records"
            aria-label="Emergency change settings"
            data={settings}
            idKey="key"
            verticalAlign="top"
            columns={settingColumns}
            narrowColumns={settingNarrowColumns}
          />
        )}

        {prRows.length > 0 ? (
          <ContentStack>
            <Heading level={3}>Emergency pull requests from latest run</Heading>
            <RegisterTable
              kind="log"
              aria-label="Emergency pull requests"
              data={prRows}
              idKey="rowId"
              verticalAlign="top"
              columns={prColumns}
              narrowColumns={prNarrowColumns}
            />
          </ContentStack>
        ) : (
          <Text color="secondary">
            No labelled emergency pull requests appeared in the latest run.
            {canRecordApproval && hasRepositories ? " Use Record retrospective approval to stamp an independent approval for any discovered repository." : ""}
          </Text>
        )}
      </ContentStack>
    </Region>
  );
}

/** Read-only Azure DevOps scopes and permissions required across the 11 checks. */
export function AccessSection({
  scopes,
  auditingConfirmedOff,
}: {
  scopes: readonly AzureDevopsScopePurpose[];
  auditingConfirmedOff: boolean;
}) {
  const description = auditingConfirmedOff
    ? "The read-only scopes and permissions the connector identity needs. Organisation auditing is currently confirmed off."
    : "The read-only scopes and permissions the connector identity needs. No write scope or token-administration scope is requested.";

  return (
    <Region title="Access" description={description}>
      <Rows aria-label="Azure DevOps access">
        {scopes.map((item) => (
          <ListItem
            key={item.scope}
            label={<MachineText>{item.scope}</MachineText>}
            description={item.purpose}
          />
        ))}
      </Rows>
    </Region>
  );
}
