import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { Heading } from "@astryxdesign/core/Heading";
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
  EmptyState,
  InlineRow,
  MachineText,
  PageFailure,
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
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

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
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={tProvider("providers.azureDevops.azureDevOpsDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt}
        onRetry={refreshFailure.retry}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.azureDevops.azureDevOpsIsDisconnected2")}
        description={tProvider("providers.azureDevops.scheduledRunsAreStoppedAndEarlierResultsStay2")}
        endContent={canReconnect ? <Button label={tProvider("providers.common.reconnect")} onClick={onReconnect} /> : undefined}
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
        title={tProvider("providers.azureDevops.needsBranch", { count: notCoveredCount, amount: formatCount(notCoveredCount) })}
        description={tProvider("providers.azureDevops.decideUndecidedRepositoriesAndSetAProductionBranch")}
      />
    );
  }
  return null;
}

/** Every Azure DevOps compliance test the API lists, each linking to its test record and latest check. */
export function TestsTable({
  rows,
  running,
}: {
  rows: readonly AzureDevOpsTestRow[];
  running: boolean;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const resultCell = (row: AzureDevOpsTestRow) => {
    if (row.result === "not_run") return <CheckResultBadge result="not_run" />;
    return (
      <TightStack>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.targetCount > 1 ? tProvider("providers.common.targets", { v0: row.targetCount }) : undefined}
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
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={tProvider("providers.common.openCheck2")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{tProvider("providers.common.notRunYet")}</Text>
  );

  const narrowColumns: TableColumn<AzureDevOpsTestRow>[] = [{
    key: "test",
    header: tProvider("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={tProvider("providers.common.openCheck2")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<AzureDevOpsTestRow>[] = [
    {
      key: "test",
      header: tProvider("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>,
    },
    {
      key: "result",
      header: tProvider("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: resultCell,
    },
    {
      key: "checked",
      header: tProvider("providers.common.checked"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: checkedCell,
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={tProvider("providers.azureDevops.azureDevOpsTests")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const notCoveredById = new Map(notCovered.map((item) => [item.repositoryId, item]));
  const projectCount = distinctProjectCount(repositories);
  const selectedCount = repositories.filter((repo) => repo.decision === "selected").length;

  const description = repositories.length === 0
    ? tProvider("providers.azureDevops.projectsAndRepositoriesAppearHereAfterConnectingOr")
    : tProvider("providers.azureDevops.repositoriesSummary", {
      projects: tProvider("providers.azureDevops.projectCount", { count: projectCount, amount: formatCount(projectCount) }),
      repositories: tProvider("providers.common.repositoryCount", { count: repositories.length, amount: formatCount(repositories.length) }),
      selected: formatCount(selectedCount),
    });

  const nameCell = (repo: AzureDevopsRepository) => {
    const flags: string[] = [];
    if (!repo.accessible) flags.push(tProvider("providers.azureDevops.noLongerAccessible"));
    if (repo.isDisabled) flags.push(tProvider("providers.azureDevops.disabled"));
    if (repo.isInMaintenance) flags.push(tProvider("providers.azureDevops.inMaintenance"));
    if (repo.decidedName && repo.decidedName !== repo.name) flags.push(tProvider("providers.azureDevops.previously", { v0: repo.decidedName }));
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
          <Text color="secondary">{repo.outOfScopeReason}</Text>
        )}
      </TightStack>
    );
  };

  const branchCell = (repo: AzureDevopsRepository) => {
    if (repo.decision === "out_of_scope") return <Text color="secondary">{tProvider("providers.azureDevops.notApplicable")}</Text>;
    if (repo.productionBranch) return <MachineText>{shortBranch(repo.productionBranch)}</MachineText>;
    return <Text color="secondary">{tProvider("providers.common.notSetYet")}</Text>;
  };

  const coverageCell = (repo: AzureDevopsRepository) => {
    const gap = notCoveredById.get(repo.repositoryId);
    if (gap) {
      return <CoverageText coverage="not_covered" detail={notCoveredReasonText(gap.reasons)} />;
    }
    if (repo.decision === "selected") {
      return <CoverageText coverage="covered" />;
    }
    return <Text color="secondary">{tProvider("providers.common.outOfScope")}</Text>;
  };

  const rowMenu = (repo: AzureDevopsRepository) => (
    <MoreMenu
      label={tProvider("providers.azureDevops.repositoryActionsFor", { v0: repoFullName(repo) })}
      alignment="end"
      isDisabled={busy}
      items={[{
        label: repo.decision ? tProvider("providers.common.changeDecision") : tProvider("providers.common.decideRepository"),
        onClick: () => onDecide(repo),
      }]}
    />
  );

  const actionsColumn: TableColumn<AzureDevopsRepository> = {
    key: "actions",
    header: tProvider("providers.common.actions"),
    width: pixel(96),
    align: "end",
    renderCell: (repo) => <Actions align="end">{rowMenu(repo)}</Actions>,
  };

  const narrowColumns: TableColumn<AzureDevopsRepository>[] = [
    {
      key: "repository",
      header: tProvider("providers.common.repository"),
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
              {tProvider("providers.azureDevops.branch")} {repo.productionBranch ? shortBranch(repo.productionBranch) : tProvider("providers.common.notSetYet")}
            </Text>
          )}
        </TightStack>
      ),
    },
    ...(canDecide ? [actionsColumn] : []),
  ];

  const columns: TableColumn<AzureDevopsRepository>[] = [
    { key: "repository", header: tProvider("providers.common.repository"), width: proportional(1.5, { minWidth: 0 }), renderCell: nameCell },
    { key: "decision", header: tProvider("providers.common.decision"), width: proportional(1.1, { minWidth: 0 }), renderCell: decisionCell },
    { key: "branch", header: tProvider("providers.common.productionBranch"), width: proportional(1, { minWidth: 0 }), renderCell: branchCell },
    { key: "coverage", header: tProvider("providers.common.coverage"), width: proportional(1.2, { minWidth: 0 }), renderCell: coverageCell },
    ...(canDecide ? [actionsColumn] : []),
  ];

  return (
    <Region title={tProvider("providers.common.repositories")} description={description}>
      {repositories.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={tProvider("providers.azureDevops.runAzureDevOpsToDiscoverProjectsAndRepositories")}
        >
          {tProvider("providers.azureDevops.noRepositoriesDiscoveredYet")}
        </EmptyState>
      ) : (
        <RegisterTable
          kind="records"
          aria-label={tProvider("providers.azureDevops.azureDevOpsRepositories")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (setting.current.state === "unset") {
    return (
      <Text color="secondary">
        {tProvider("providers.azureDevops.noDefaultSetAValueBeforeLabelledEmergency")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  function settingMenuItems(setting: TestSetting): DropdownMenuOption[] {
    const items: DropdownMenuOption[] = [{
      label: tProvider("providers.common.change", { v0: setting.label.toLowerCase() }),
      isDisabled: settingsBusy,
      onClick: () => onEditSetting(setting),
    }];
    if (setting.current.state === "operator") {
      items.push({
        label: tProvider("providers.common.clearSetting"),
        isDisabled: settingsBusy,
        onClick: () => onClearSetting(setting),
      });
    }
    return items;
  }

  const settingAbout = (setting: TestSetting) => (
    <TightStack>
      <Text weight="semibold">{setting.label}</Text>
      <Text color="secondary">{setting.description}</Text>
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
      label={tProvider("providers.azureDevops.moreActionsFor", { v0: setting.label.toLowerCase() })}
      alignment="end"
      items={settingMenuItems(setting)}
    />
  );

  const settingActionsColumn: TableColumn<TestSetting> = {
    key: "actions",
    header: tProvider("providers.common.actions"),
    width: pixel(96),
    align: "end",
    renderCell: (setting) => <Actions align="end">{settingMenu(setting)}</Actions>,
  };

  const settingNarrowColumns: TableColumn<TestSetting>[] = [
    {
      key: "key",
      header: tProvider("providers.common.setting"),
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
    { key: "label", header: tProvider("providers.common.setting"), width: proportional(1.5, { minWidth: 0 }), renderCell: settingAbout },
    { key: "value", header: tProvider("providers.common.value"), width: proportional(1.3, { minWidth: 0 }), renderCell: settingValue },
    ...(canChangeSettings ? [settingActionsColumn] : []),
  ];

  const prRows: EmergencyPrRow[] = emergencyPrs.map((receipt) => ({
    ...receipt,
    rowId: `${receipt.repositoryId}:${receipt.pullRequestId}`,
  }));

  const prTitle = (row: EmergencyPrRow) => (
    <TightStack>
      <Text weight="semibold">{tProvider("providers.azureDevops.pullRequest")}{row.pullRequestId}</Text>
      <SupportingLine facts={[
        <MachineText key="repo" type="supporting">{row.repositoryName}</MachineText>,
        row.emergencyLabelMatched ? tProvider("providers.azureDevops.label2", { v0: row.emergencyLabelMatched }) : null,
      ]} />
    </TightStack>
  );

  const prOutcome = (row: EmergencyPrRow) => (
    <TightStack>
      <CheckResultBadge result={normalizeCheckResult(row.outcome)} />
      <SupportingLine facts={[
        PR_VERDICT_LABELS[row.verdict],
        row.retrospectiveDeadline ? <>{tProvider("providers.azureDevops.deadline")} <DateText value={row.retrospectiveDeadline} withTime /></> : null,
      ]} />
    </TightStack>
  );

  const prApproval = (row: EmergencyPrRow) => {
    const approval = row.retrospectiveApproval;
    if (!approval) return <Text color="secondary">{tProvider("providers.common.noneRecorded")}</Text>;
    const approverId = approval.approverAdoId?.trim();
    return (
      <TightStack>
        <DateText value={approval.approvedAt} withTime />
        <SupportingLine facts={[
          approverId
            ? <MachineText key="approver" type="supporting">{approverId}</MachineText>
            : tProvider("providers.azureDevops.approverRecorded"),
          approval.reason,
        ]} />
      </TightStack>
    );
  };

  const prMenu = (row: EmergencyPrRow) => (
    <MoreMenu
      label={tProvider("providers.azureDevops.retrospectiveApprovalActionsForPullRequest", { v0: row.pullRequestId })}
      alignment="end"
      items={[{
        label: row.retrospectiveApproval ? tProvider("providers.azureDevops.replaceRetrospectiveApproval") : tProvider("providers.common.recordRetrospectiveApproval"),
        onClick: () => onOpenApproval({ repositoryId: row.repositoryId, pullRequestId: row.pullRequestId }),
      }]}
    />
  );

  const prActionsColumn: TableColumn<EmergencyPrRow> = {
    key: "actions",
    header: tProvider("providers.common.actions"),
    width: pixel(96),
    align: "end",
    renderCell: (row) => <Actions align="end">{prMenu(row)}</Actions>,
  };

  const prNarrowColumns: TableColumn<EmergencyPrRow>[] = [
    {
      key: "rowId",
      header: tProvider("providers.common.pullRequest2"),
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
    { key: "pr", header: tProvider("providers.common.pullRequest2"), width: proportional(1.2, { minWidth: 0 }), renderCell: prTitle },
    { key: "outcome", header: tProvider("providers.common.outcome"), width: proportional(1.4, { minWidth: 0 }), renderCell: prOutcome },
    { key: "approval", header: tProvider("providers.common.retrospectiveApproval"), width: proportional(1.3, { minWidth: 0 }), renderCell: prApproval },
    ...(canRecordApproval ? [prActionsColumn] : []),
  ];

  const regionActions = canRecordApproval && hasRepositories ? (
    <Button
      label={tProvider("providers.common.recordRetrospectiveApproval")}
      variant="secondary"
      onClick={() => onOpenApproval()}
    />
  ) : undefined;

  return (
    <Region
      title={tProvider("providers.azureDevops.emergencyChanges")}
      description={tProvider("providers.azureDevops.emergencyChangeSettingsForCompletedPullRequestsAnd")}
      actions={regionActions}
    >
      <ContentStack>
        {!canReadSettings ? (
          <Text color="secondary">
            {tProvider("providers.azureDevops.emergencyChangeSettingsRequireTestCatalogueAccessAsk")}
          </Text>
        ) : settingsState === "loading" ? (
          <RegionSkeleton label={tProvider("providers.common.loadingEmergencyChangeSettings")} rows={2} />
        ) : settingsState === "error" ? (
          <PageFailure
            kind="load"
            title={tProvider("providers.common.emergencyChangeSettingsCouldNotBeLoaded")}
            description={tProvider("providers.azureDevops.theEmergencyChangeLabelAndRetrospectiveApprovalWindow")}
            onRetry={onRetrySettings}
          />
        ) : (
          <RegisterTable
            kind="records"
            aria-label={tProvider("providers.azureDevops.emergencyChangeSettings")}
            data={settings}
            idKey="key"
            verticalAlign="top"
            columns={settingColumns}
            narrowColumns={settingNarrowColumns}
          />
        )}

        {prRows.length > 0 ? (
          <ContentStack>
            <Heading level={3}>{tProvider("providers.azureDevops.emergencyPullRequestsFromLatestRun")}</Heading>
            <RegisterTable
              kind="log"
              aria-label={tProvider("providers.azureDevops.emergencyPullRequests")}
              data={prRows}
              idKey="rowId"
              verticalAlign="top"
              columns={prColumns}
              narrowColumns={prNarrowColumns}
            />
          </ContentStack>
        ) : (
          <Text color="secondary">
            {tProvider("providers.azureDevops.noLabelledEmergencyPullRequestsAppearedInThe")}
            {canRecordApproval && hasRepositories ? tProvider("providers.azureDevops.useRecordRetrospectiveApprovalToStampAnIndependent") : ""}
          </Text>
        )}
      </ContentStack>
    </Region>
  );
}

/** Read-only Azure DevOps scopes and permissions required across the checks. */
export function AccessSection({
  scopes,
  auditingConfirmedOff,
}: {
  scopes: readonly AzureDevopsScopePurpose[];
  auditingConfirmedOff: boolean;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const description = auditingConfirmedOff
    ? tProvider("providers.azureDevops.theReadOnlyScopesAndPermissionsTheConnector")
    : tProvider("providers.azureDevops.theReadOnlyScopesAndPermissionsTheConnector2");

  return (
    <Region title={tProvider("providers.common.access")} description={description}>
      <Rows aria-label={tProvider("providers.azureDevops.azureDevOpsAccess")}>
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
