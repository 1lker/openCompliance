import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useCallback, useId, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { reasonText } from "../test-catalog/display";
import type { SettingChange } from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  MachineText,
  Page,
  PageHeaderMenu,
  Region,
  Rows,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import {
  GitlabConnectDrawer,
  TokenExpiryWarningDialog,
  type GitlabConnectDrawerMode,
} from "./GitlabConnectOverlays";
import { GitlabEmergencySettingsRegion, GitlabSettingDialog } from "./GitlabEmergencySettingsRegion";
import { GitlabProjectDecisionDrawer, GitlabProjectsRegion } from "./GitlabProjectsRegion";
import {
  GitlabRetrospectiveApprovalDrawer,
  GitlabRetrospectiveApprovalsRegion,
} from "./GitlabRetrospectiveApprovalsRegion";
import { GitlabTestsRegion, type GitlabCatalogState } from "./GitlabTestsRegion";
import {
  describeConnectError,
  describeProjectDecisionError,
  describeRetroApprovalError,
  describeRunError,
  describeScheduleError,
  EMERGENCY_LABEL_KEY,
  extractRetroApproverError,
  isAccessFailure,
  RETROSPECTIVE_APPROVAL_DAYS_KEY,
  type GitlabConnectRequest,
  type GitlabConnectionStatus,
  type GitlabDecideProjectRequest,
  type GitlabProjectRecord,
  type GitlabRetrospectiveApprovalRequest,
} from "./transport";
import { useGitlabConnection, type GitlabSettingEntry } from "./useGitlabConnection";

const GITLAB_MARK = { kind: "connector", id: "gitlab" } as const;
const SCHEDULE_SUBTITLE = "Scheduled runs collect GitLab merge requests and project approval settings at this UTC interval until turned off.";

type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  catalogFailed: boolean;
  catalogRefetchFailed: boolean;
  catalogLoadedAt: string | null;
  retry: () => void;
};

function formatWarningDays(days: number | null): string {
  if (days === null) return "Not set";
  if (days === 0) return "On expiry day";
  return days === 1 ? "1 day before expiry" : `${days} days before expiry`;
}

function describeSettingSaveError(error: unknown): string {
  if (error instanceof ControlApiError && error.code === "invalid_required_approvals") {
    return "Required approvals must be whole numbers from 1 to 100, with fewest no more than most.";
  }
  if (error instanceof ControlApiError && error.status === 400) {
    return "This value does not fit the setting.";
  }
  return "Could not save the setting. Try again.";
}

/**
 * The one page-level notice shown above the facts strip, ordered most pressing first:
 * failed refresh/catalog reads, disconnected connection, failed latest run, token expiry
 * warning, degraded/revoked health, undecided projects, then unset emergency settings.
 */
function PageNotice({
  status,
  dataFailure,
  undecidedCount,
  unsetEmergencyLabels,
}: {
  status: GitlabConnectionStatus;
  dataFailure: DataFailure | null;
  undecidedCount: number;
  unsetEmergencyLabels: readonly string[];
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="GitLab data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.catalogRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The tests catalog could not be refreshed"
          description={dataFailure.catalogLoadedAt
            ? <>Showing test results loaded at <DateText value={dataFailure.catalogLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.catalogFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="The tests catalog could not be loaded"
          description="Catalog history for GitLab tests could not be loaded. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (!status.connected && status.connection !== null) {
    return (
      <Banner
        status="warning"
        role="status"
        title="GitLab is disconnected"
        description="The sealed token was wiped and scheduled runs are stopped. Earlier runs, checks, and receipts remain readable. Reconnect GitLab on this page to collect again."
      />
    );
  }

  if (status.latestRun?.failure) {
    return (
      <Banner
        status="error"
        role="alert"
        title="The latest GitLab run failed"
        description={status.latestRun.failure}
      />
    );
  }

  const expiryWarning = status.connection?.tokenExpiryWarning ?? status.latestRun?.tokenExpiryWarning ?? null;
  if (status.connected && expiryWarning) {
    return (
      <Banner
        status="warning"
        role="status"
        title={expiryWarning.expiresBeforeNextRun
          ? "GitLab access token expires before the next scheduled run"
          : "GitLab access token is approaching expiry"}
        description={expiryWarning.message}
      />
    );
  }

  if (status.connected && (status.health === "revoked" || status.health === "degraded")) {
    return (
      <Banner
        status="warning"
        role="status"
        title={status.health === "revoked"
          ? "GitLab refused the access token"
          : "GitLab connection needs attention"}
        description={status.healthReason
          ? `${reasonText([status.healthReason])}. Verify the server token and project permissions, then run again.`
          : "Verify the server token in OPEN_COMPLIANCE_GITLAB_TOKEN_FILE and run again."}
      />
    );
  }

  if (status.connected && undecidedCount > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`${undecidedCount} GitLab ${undecidedCount === 1 ? "project is" : "projects are"} not decided yet`}
        description="Select which projects are in scope and which are out of scope below so collection checks the right production branches."
      />
    );
  }

  if (status.connected && unsetEmergencyLabels.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`${unsetEmergencyLabels.join(" and ")} not set yet`}
        description="Emergency merge requests stay insufficient evidence until these settings are set explicitly below. Open Compliance never applies a default."
      />
    );
  }

  return null;
}

/** GitLab connection page: server-file token connection, project scope, emergency settings, retrospective approvals, schedule, and access. */
export default function GitLabConnection({ access }: { access: WorkspaceAccess }) {
  const headingId = useId();
  const toast = useActionToast();

  const [connectMode, setConnectMode] = useState<GitlabConnectDrawerMode | null>(null);
  const [connectError, setConnectError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [editingWarning, setEditingWarning] = useState(false);
  const [warningError, setWarningError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const [decidingProject, setDecidingProject] = useState<GitlabProjectRecord | null>(null);
  const [decisionError, setDecisionError] = useState("");
  const [retroOpen, setRetroOpen] = useState(false);
  const [retroError, setRetroError] = useState("");
  const [retroApproverError, setRetroApproverError] = useState("");
  const [editingSetting, setEditingSetting] = useState<GitlabSettingEntry | null>(null);
  const [settingError, setSettingError] = useState("");

  const {
    effectiveAccess,
    canAdminister,
    canReadTests,
    canChangeTestSettings,
    status,
    connectionQuery,
    catalogQuery,
    mergedMrRuleQuery,
    approvalRuleQuery,
    ruleSettings,
    recordedApprovals,
    anyMutating,
    connectMutation,
    disconnectMutation,
    runMutation,
    scheduleMutation,
    decideProjectMutation,
    retroApprovalMutation,
    changeSettingMutation,
    refreshConnection,
    retryRules,
    retryFailedReads,
  } = useGitlabConnection(access);

  const openConnectDrawer = useCallback((mode: GitlabConnectDrawerMode) => {
    toast.clearFailures();
    setConnectError("");
    setConnectMode(mode);
  }, [toast]);

  const handleConnect = useCallback((request: GitlabConnectRequest) => {
    setConnectError("");
    const wasVerify = connectMode === "verify";
    connectMutation.mutate(request, {
      onSuccess: () => {
        setConnectMode(null);
        toast.done(wasVerify ? "GitLab connection verified" : "GitLab connected");
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          setConnectMode(null);
          return;
        }
        setConnectError(describeConnectError(error));
      },
    });
  }, [connectMode, connectMutation, toast]);

  const handleDisconnect = useCallback(() => {
    setDisconnectError("");
    disconnectMutation.mutate(undefined, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done("GitLab disconnected");
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          setConfirmingDisconnect(false);
          return;
        }
        if (error instanceof ControlApiError && error.status === 404) {
          setConfirmingDisconnect(false);
          refreshConnection();
          toast.failed("GitLab is already disconnected.");
          return;
        }
        setDisconnectError("GitLab could not be disconnected. Try again.");
      },
    });
  }, [disconnectMutation, refreshConnection, toast]);

  const handleRunNow = useCallback(() => {
    toast.clearFailures();
    runMutation.mutate({}, {
      onSuccess: (summary) => {
        if (summary.failure) {
          toast.failed(summary.failure);
        } else {
          toast.done(summary.complete ? "GitLab collection completed" : "GitLab collection finished with gaps");
        }
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const message = describeRunError(error);
        const retryable = !(error instanceof ControlApiError
          && (error.status === 404 || error.code === "gitlab_run_in_progress" || error.code === "connector_disconnected" || error.code === "collection_paused"));
        toast.failed(message, retryable ? { retry: handleRunNow } : undefined);
        refreshConnection();
      },
    });
  }, [refreshConnection, runMutation, toast]);

  const openScheduleDialog = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const handleScheduleChange = useCallback((intervalHours: number | null, enabled: boolean, fromDialog: boolean) => {
    setScheduleError("");
    scheduleMutation.mutate({ intervalHours, enabled }, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          setEditingSchedule(false);
          return;
        }
        const message = describeScheduleError(error);
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refreshConnection();
      },
    });
  }, [refreshConnection, scheduleMutation, toast]);

  const openWarningDialog = useCallback(() => {
    toast.clearFailures();
    setWarningError("");
    setEditingWarning(true);
  }, [toast]);

  const handleWarningChange = useCallback((days: number | null) => {
    if (!status?.connection) return;
    setWarningError("");
    scheduleMutation.mutate({
      intervalHours: status.connection.intervalHours,
      enabled: status.connection.scheduleEnabled,
      tokenExpiryWarningDays: days,
    }, {
      onSuccess: () => {
        setEditingWarning(false);
        toast.done(days === null ? "Token expiry warning cleared" : "Token expiry warning saved");
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          setEditingWarning(false);
          return;
        }
        setWarningError(describeScheduleError(error));
        refreshConnection();
      },
    });
  }, [refreshConnection, scheduleMutation, status?.connection, toast]);

  const openProjectDrawer = useCallback((project: GitlabProjectRecord) => {
    toast.clearFailures();
    setDecisionError("");
    setDecidingProject(project);
  }, [toast]);

  const handleDecideProject = useCallback((projectId: number, request: GitlabDecideProjectRequest) => {
    setDecisionError("");
    decideProjectMutation.mutate({ projectId, request }, {
      onSuccess: (response) => {
        setDecidingProject(null);
        if (!response.reachable) {
          toast.failed(
            response.unreachableReason
              ? `Project decision saved, but GitLab could not reach it: ${response.unreachableReason}`
              : "Project decision saved, but the configured token could not reach the project.",
          );
        } else {
          toast.done(request.decision === "selected" ? "Project selected" : "Project marked out of scope");
        }
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          setDecidingProject(null);
          return;
        }
        setDecisionError(describeProjectDecisionError(error));
        refreshConnection();
      },
    });
  }, [decideProjectMutation, refreshConnection, toast]);

  const openRetroDrawer = useCallback(() => {
    toast.clearFailures();
    setRetroError("");
    setRetroApproverError("");
    setRetroOpen(true);
  }, [toast]);

  const handleRecordRetroApproval = useCallback((request: GitlabRetrospectiveApprovalRequest, projectPath: string) => {
    setRetroError("");
    setRetroApproverError("");
    retroApprovalMutation.mutate({ request, projectPath }, {
      onSuccess: () => {
        setRetroOpen(false);
        toast.done(`Retrospective approval recorded for !${request.mergeRequestIid}`);
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          setRetroOpen(false);
          return;
        }
        const approverFailure = extractRetroApproverError(error);
        if (approverFailure) {
          setRetroApproverError(approverFailure.message);
          return;
        }
        setRetroError(describeRetroApprovalError(error));
        refreshConnection();
      },
    });
  }, [refreshConnection, retroApprovalMutation, toast]);

  const handleSaveSetting = useCallback((ruleId: string, key: string, change: SettingChange, label: string, fromDialog: boolean) => {
    setSettingError("");
    changeSettingMutation.mutate({ ruleId, key, change }, {
      onSuccess: () => {
        setEditingSetting(null);
        toast.done(change.state === "cleared" ? `${label} cleared` : `${label} saved`);
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          setEditingSetting(null);
          return;
        }
        const message = describeSettingSaveError(error);
        if (fromDialog) setSettingError(message);
        else toast.failed(message);
      },
    });
  }, [changeSettingMutation, toast]);

  const unsetEmergencyLabels = useMemo(() => {
    if (!canReadTests) return [];
    const targetKeys = new Set([EMERGENCY_LABEL_KEY, RETROSPECTIVE_APPROVAL_DAYS_KEY]);
    return ruleSettings
      .filter((entry) => targetKeys.has(entry.setting.key) && entry.setting.current.state === "unset")
      .map((entry) => entry.setting.label);
  }, [canReadTests, ruleSettings]);

  if (status === null && !(connectionQuery.isError && !connectionQuery.isFetching)) {
    return <WorkspacePending view="gitlab" />;
  }

  if (status === null) {
    return (
      <Page type="connection" mark={GITLAB_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the GitLab connection</Heading>}
          description="The connection and latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => void connectionQuery.refetch()} />}
        />
      </Page>
    );
  }

  if (!status.configured) {
    return (
      <Page type="connection" mark={GITLAB_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="GitLab"
          labelledBy={headingId}
          access={effectiveAccess}
          consequence="GitLab merge-request and approval tests cannot run until the server administrator sets up a read-only GitLab access token file for this workspace."
        />
      </Page>
    );
  }

  const connection = status.connection;
  const connected = status.connected;
  const scheduleEnabled = connection?.scheduleEnabled ?? false;
  const intervalHours = connection?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = status.latestRun ? "Run again" : "Run now";
  const selectedCount = status.projects.filter((project) => project.decision === "selected").length;
  const undecidedCount = status.projects.filter(
    (project) => project.decision !== "selected" && project.decision !== "out_of_scope",
  ).length;

  const catalogState: GitlabCatalogState = !canReadTests
    ? "disabled"
    : catalogQuery.data
      ? "ready"
      : catalogQuery.isError && !catalogQuery.isFetching
        ? "error"
        : "loading";

  const dataFailure: DataFailure | null =
    connectionQuery.isRefetchError || (canReadTests && (catalogQuery.isRefetchError || catalogState === "error"))
      ? {
        connectionRefetchFailed: connectionQuery.isRefetchError,
        connectionLoadedAt: connectionQuery.dataUpdatedAt > 0
          ? new Date(connectionQuery.dataUpdatedAt).toISOString()
          : null,
        catalogFailed: canReadTests && catalogState === "error",
        catalogRefetchFailed: canReadTests && catalogQuery.isRefetchError,
        catalogLoadedAt: catalogQuery.dataUpdatedAt > 0
          ? new Date(catalogQuery.dataUpdatedAt).toISOString()
          : null,
        retry: retryFailedReads,
      }
      : null;

  const linksOut = [
    { label: "Open Setup check", href: views["setup-check"].href },
    { label: "Manage connectors", href: views.connectors.href },
  ];

  const headerActions = !canAdminister ? null : !connected ? (
    <>
      <Button
        label={connection ? "Reconnect GitLab" : "Connect GitLab"}
        variant="primary"
        isDisabled={anyMutating}
        onClick={() => openConnectDrawer(connection ? "reconnect" : "connect")}
      />
      <PageHeaderMenu label="GitLab connection actions" items={linksOut} />
    </>
  ) : (
    <>
      {!scheduleEnabled && (
        <Button
          label="Enable schedule"
          variant="secondary"
          isDisabled={anyMutating}
          onClick={openScheduleDialog}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={runMutation.isPending}
        isDisabled={anyMutating}
        onClick={handleRunNow}
      />
      <PageHeaderMenu
        label="GitLab connection actions"
        items={[
          {
            label: "Verify connection",
            isDisabled: anyMutating,
            onClick: () => openConnectDrawer("verify"),
          },
          ...(scheduleEnabled ? [
            { label: "Edit schedule", isDisabled: anyMutating, onClick: openScheduleDialog },
            {
              label: "Disable schedule",
              isDisabled: anyMutating,
              onClick: () => handleScheduleChange(intervalHours, false, false),
            },
          ] : []),
          {
            label: "Token expiry warning",
            isDisabled: anyMutating,
            onClick: openWarningDialog,
          },
          { type: "divider" as const },
          ...linksOut,
          { type: "divider" as const },
          {
            label: "Disconnect",
            variant: "destructive" as const,
            isDisabled: anyMutating,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          },
        ]}
      />
    </>
  );

  const facts = connection ? (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Instance">
          <MachineText>{connection.baseUrl}</MachineText>
        </MetadataListItem>
        <MetadataListItem label="Projects in scope">
          {status.projects.length === 0 ? "None yet" : `${selectedCount} of ${status.projects.length} selected`}
        </MetadataListItem>
        <MetadataListItem label="Schedule">
          {scheduleEnabled && connection.intervalHours ? intervalText(connection.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {runMutation.isPending
            ? <LifecycleText kind="connector_run" state="running" />
            : status.latestRun
              ? <DateText value={status.latestRun.finishedAt} withTime />
              : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : !connected
              ? "Stopped"
              : "Not scheduled"}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  ) : undefined;

  const scopes = connection
    ? [...new Set([...status.requiredScopes, ...connection.tokenScopes])]
    : status.requiredScopes;

  const overlays = (
    <>
      <GitlabConnectDrawer
        key={connectMode ?? "closed"}
        mode={connectMode}
        connection={connection}
        busy={connectMutation.isPending}
        error={connectError}
        onSubmit={handleConnect}
        onClose={() => { setConnectMode(null); setConnectError(""); }}
      />

      {editingSchedule && (
        <ScheduleDialog
          enabled={scheduleEnabled}
          intervalHours={intervalHours}
          busy={scheduleMutation.isPending}
          error={scheduleError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => handleScheduleChange(hours, true, true)}
          onClose={() => { setEditingSchedule(false); setScheduleError(""); }}
        />
      )}

      {editingWarning && connection && (
        <TokenExpiryWarningDialog
          currentDays={connection.tokenExpiryWarningDays}
          busy={scheduleMutation.isPending}
          error={warningError}
          onSave={handleWarningChange}
          onClose={() => { setEditingWarning(false); setWarningError(""); }}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect GitLab?"
          description="The sealed GitLab token is deleted and scheduled runs stop. Every earlier run, check, and receipt stays readable and exportable. You can reconnect later from this page."
          actionLabel="Disconnect"
          actionVariant="destructive"
          isBusy={disconnectMutation.isPending}
          error={disconnectError || undefined}
          onConfirm={handleDisconnect}
        />
      )}

      <GitlabProjectDecisionDrawer
        key={decidingProject ? `${decidingProject.projectId}:${decidingProject.decision}:${decidingProject.productionBranch ?? ""}` : "closed"}
        project={decidingProject}
        busy={decideProjectMutation.isPending}
        error={decisionError}
        onSave={handleDecideProject}
        onClose={() => { setDecidingProject(null); setDecisionError(""); }}
      />

      <GitlabRetrospectiveApprovalDrawer
        key={retroOpen ? "open" : "closed"}
        isOpen={retroOpen}
        projects={status.projects}
        busy={retroApprovalMutation.isPending}
        error={retroError}
        approverError={retroApproverError}
        onClearApproverError={() => setRetroApproverError("")}
        onSubmit={handleRecordRetroApproval}
        onClose={() => { setRetroOpen(false); setRetroError(""); setRetroApproverError(""); }}
      />

      <GitlabSettingDialog
        key={editingSetting ? `${editingSetting.ruleId}:${editingSetting.setting.key}` : "closed"}
        entry={editingSetting}
        busy={changeSettingMutation.isPending}
        error={settingError}
        onSave={(ruleId, key, change, label) => handleSaveSetting(ruleId, key, change, label, true)}
        onClose={() => { setEditingSetting(null); setSettingError(""); }}
      />
    </>
  );

  const rulesLoading = canReadTests && (mergedMrRuleQuery.isPending || approvalRuleQuery.isPending);
  const rulesError = canReadTests && (mergedMrRuleQuery.isError || approvalRuleQuery.isError);

  return (
    <Page
      type="connection"
      mark={GITLAB_MARK}
      status={<ConnectorHealthText state={connected ? status.health : "not_configured"} />}
      actions={headerActions}
      notice={(
        <PageNotice
          status={status}
          dataFailure={dataFailure}
          undecidedCount={undecidedCount}
          unsetEmergencyLabels={unsetEmergencyLabels}
        />
      )}
      facts={facts}
      overlays={overlays}
    >
      {connection === null ? (
        <>
          <EmptyState
            headingLevel={2}
            title="Connect GitLab"
            description="Connect verifies the read_api token from OPEN_COMPLIANCE_GITLAB_TOKEN_FILE on the server and discovers accessible GitLab groups and projects."
          />

          <Region
            title="Access"
            description="Open Compliance reads GitLab using the server-managed read_api token file and writes nothing to GitLab."
          >
            <Rows aria-label="GitLab access">
              {scopes.map((scope) => (
                <ListItem
                  key={scope}
                  label={<MachineText>{scope}</MachineText>}
                  description={scope === "read_api"
                    ? "Read projects, protected branches, approval rules, and merge requests. Write scopes are refused."
                    : "Scope reported on the GitLab token."}
                  endContent={<LifecycleText kind="connector_scope" state="unchecked" />}
                />
              ))}
            </Rows>
          </Region>
        </>
      ) : (
        <>
          <GitlabTestsRegion
            latestRun={status.latestRun}
            catalogEntries={catalogQuery.data?.entries}
            catalogState={catalogState}
            running={runMutation.isPending}
            connected={connected}
            scheduleEnabled={scheduleEnabled}
          />

          <GitlabProjectsRegion
            projects={status.projects}
            connected={connected}
            canDecide={connected && canAdminister}
            busy={anyMutating}
            onDecide={openProjectDrawer}
          />

          <GitlabEmergencySettingsRegion
            canReadTests={canReadTests}
            canChangeSettings={canChangeTestSettings}
            loading={rulesLoading}
            error={rulesError}
            entries={ruleSettings}
            busy={anyMutating}
            onEdit={(entry) => {
              toast.clearFailures();
              setSettingError("");
              setEditingSetting(entry);
            }}
            onClear={(entry) => handleSaveSetting(
              entry.ruleId,
              entry.setting.key,
              { state: "cleared" },
              entry.setting.label,
              false,
            )}
            onRetry={retryRules}
          />

          <GitlabRetrospectiveApprovalsRegion
            connected={connected}
            canRecord={canAdminister}
            projects={status.projects}
            approvals={recordedApprovals}
            busy={anyMutating}
            onOpenDrawer={openRetroDrawer}
          />

          <Region
            title="Schedule"
            description="Scheduled runs collect merge request approvals and project approval settings on a repeating UTC interval."
            menu={connected && canAdminister ? (
              <MoreMenu
                label="Schedule actions"
                alignment="end"
                isDisabled={anyMutating}
                items={[
                  {
                    label: scheduleEnabled ? "Edit schedule" : "Enable schedule",
                    isDisabled: anyMutating,
                    onClick: openScheduleDialog,
                  },
                  ...(scheduleEnabled ? [{
                    label: "Disable schedule",
                    isDisabled: anyMutating,
                    onClick: () => handleScheduleChange(intervalHours, false, false),
                  }] : []),
                  {
                    label: "Token expiry warning",
                    isDisabled: anyMutating,
                    onClick: openWarningDialog,
                  },
                ]}
              />
            ) : undefined}
          >
            <Facts placement="page" aria-label="Schedule details">
              <MetadataListItem label="Status">
                <LifecycleText kind="test" state={scheduleEnabled ? "enabled" : "disabled"} />
              </MetadataListItem>
              <MetadataListItem label="Interval">
                {scheduleEnabled && connection.intervalHours ? intervalText(connection.intervalHours) : "Not scheduled"}
              </MetadataListItem>
              <MetadataListItem label="Next run">
                {connection.nextRunAt
                  ? <DateText value={connection.nextRunAt} withTime />
                  : !connected
                    ? "Stopped"
                    : "Not scheduled"}
              </MetadataListItem>
              <MetadataListItem label="Token expiry warning">
                {formatWarningDays(connection.tokenExpiryWarningDays)}
              </MetadataListItem>
            </Facts>
          </Region>

          <Region
            title="Access"
            description="Open Compliance reads GitLab using the server-managed read_api token file (OPEN_COMPLIANCE_GITLAB_TOKEN_FILE) and writes nothing to GitLab."
          >
            <Facts placement="page" aria-label="GitLab access details">
              <MetadataListItem label="Connected by">
                <Person person={connection.connectedBy} secondary={<DateText value={connection.connectedAt} />} />
              </MetadataListItem>
              <MetadataListItem label="Token">
                {connection.tokenName ? <MachineText>{connection.tokenName}</MachineText> : "Unnamed token"}
              </MetadataListItem>
              <MetadataListItem label="Token expires">
                {connection.tokenExpiresAt ? <DateText value={connection.tokenExpiresAt} /> : "No expiry reported"}
              </MetadataListItem>
              <MetadataListItem label="TLS trust">
                {connection.hasPrivateCa ? "Private CA bundle configured" : "System root certificates"}
              </MetadataListItem>
            </Facts>
            {scopes.length > 0 && (
              <Rows aria-label="GitLab access">
                {scopes.map((scope) => (
                  <ListItem
                    key={scope}
                    label={<MachineText>{scope}</MachineText>}
                    description={scope === "read_api"
                      ? "Read projects, protected branches, approval rules, and merge requests. Write scopes are refused."
                      : "Scope reported on the GitLab token."}
                    endContent={(
                      <LifecycleText
                        kind="connector_scope"
                        state={!connected ? "unchecked" : connection.tokenScopes.includes(scope) ? "granted" : "missing"}
                      />
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>
        </>
      )}
    </Page>
  );
}
