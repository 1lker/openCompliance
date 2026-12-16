import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useCallback, useId, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError } from "../shared/apiError";
import { reasonText } from "../test-catalog/display";
import type { SettingChange } from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, EmptyState, Facts, MachineText, Page, PageFailure, PageHeaderMenu, Region, Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { runFailureDetails, runFailureToast } from "./copy";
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
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

const GITLAB_MARK = { kind: "connector", id: "gitlab" } as const;
const scheduleSubtitleText = () => connectorText("providers.gitlab.scheduledRunsCollectGitLabMergeRequestsAndProject");

type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  catalogFailed: boolean;
  catalogRefetchFailed: boolean;
  catalogLoadedAt: string | null;
  retry: () => void;
};

function formatWarningDays(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  if (days === 0) return connectorText("providers.gitlab.onExpiryDay");
  return connectorText("providers.gitlab.daysBeforeExpiryCount", { count: days, amount: formatCount(days) });
}

function describeSettingSaveError(error: unknown): string {
  if (error instanceof ApiError && error.code === "invalid_required_approvals") {
    return connectorText("providers.gitlab.requiredApprovalsMustBeWholeNumbersFrom1");
  }
  if (error instanceof ApiError && error.status === 400) {
    return connectorText("providers.common.thisValueDoesNotFitTheSetting");
  }
  return connectorText("providers.common.couldNotSaveTheSettingTryAgain");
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.gitlab.gitlabDataCouldNotBeRefreshed")}
          loadedAt={dataFailure.connectionLoadedAt ?? undefined}
          description={dataFailure.connectionLoadedAt ? undefined : tProvider("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.catalogRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.common.theTestsCatalogCouldNotBeRefreshed")}
          loadedAt={dataFailure.catalogLoadedAt ?? undefined}
          description={dataFailure.catalogLoadedAt ? undefined : tProvider("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.catalogFailed) {
      return (
        <PageFailure
          kind="load"
          title={tProvider("providers.common.theTestsCatalogCouldNotBeLoaded")}
          description={tProvider("providers.gitlab.catalogHistoryForGitLabTestsCouldNotBe")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (!status.connected && status.connection !== null) {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.gitlab.gitlabIsDisconnected")}
        description={tProvider("providers.gitlab.theSealedTokenWasWipedAndScheduledRuns")}
      />
    );
  }

  const runFailure = runFailureDetails(status.latestRun?.failure);
  if (runFailure) {
    return (
      <Banner
        status="error"
        role="alert"
        title={runFailure.title}
        description={runFailure.description}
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
          ? tProvider("providers.gitlab.gitlabAccessTokenExpiresBeforeTheNextScheduled")
          : tProvider("providers.gitlab.gitlabAccessTokenIsApproachingExpiry")}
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
          ? tProvider("providers.gitlab.gitlabRefusedTheAccessToken")
          : tProvider("providers.gitlab.gitlabConnectionNeedsAttention")}
        description={status.healthReason
          ? tProvider("providers.gitlab.verifyTheServerTokenAndProjectPermissionsThen", { v0: reasonText([status.healthReason]) })
          : tProvider("providers.gitlab.verifyTheServerTokenAndRunAgain")}
      />
    );
  }

  if (status.connected && undecidedCount > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.gitlab.undecidedProjects", { count: undecidedCount, amount: formatCount(undecidedCount) })}
        description={tProvider("providers.gitlab.selectWhichProjectsAreInScopeAndWhich")}
      />
    );
  }

  if (status.connected && unsetEmergencyLabels.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.gitlab.notSetYet2", { v0: unsetEmergencyLabels.join(" and ") })}
        description={tProvider("providers.gitlab.emergencyMergeRequestsStayInsufficientEvidenceUntilThese")}
      />
    );
  }

  return null;
}

/** GitLab connection page: server-file token connection, project scope, emergency settings, retrospective approvals, schedule, and access. */
export default function GitLabConnection({ access }: { access: WorkspaceAccess }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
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
        toast.done(wasVerify ? tProvider("providers.gitlab.gitlabConnectionVerified") : tProvider("providers.gitlab.gitlabConnected"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setConnectMode(null));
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
        toast.done(tProvider("providers.gitlab.gitlabDisconnected"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setConfirmingDisconnect(false));
          return;
        }
        if (error instanceof ApiError && error.status === 404) {
          setConfirmingDisconnect(false);
          refreshConnection();
          toast.failed(tProvider("providers.gitlab.gitlabIsAlreadyDisconnected"));
          return;
        }
        setDisconnectError(tProvider("providers.gitlab.gitlabCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [disconnectMutation, refreshConnection, toast]);

  const handleRunNow = useCallback(() => {
    toast.clearFailures();
    runMutation.mutate({}, {
      onSuccess: (summary) => {
        if (summary.failure) {
          toast.failed(runFailureToast(summary.failure));
        } else {
          toast.done(summary.complete ? tProvider("providers.gitlab.gitlabCollectionCompleted") : tProvider("providers.gitlab.gitlabCollectionFinishedWithGaps"));
        }
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const message = describeRunError(error);
        const retryable = !(error instanceof ApiError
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
        toast.done(enabled ? tProvider("providers.common.scheduleSaved") : tProvider("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setEditingSchedule(false));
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
        toast.done(days === null ? tProvider("providers.gitlab.tokenExpiryWarningCleared") : tProvider("providers.gitlab.tokenExpiryWarningSaved"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setEditingWarning(false));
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
              ? tProvider("providers.gitlab.projectDecisionSavedButGitLabCouldNotReach", { v0: response.unreachableReason })
              : tProvider("providers.gitlab.projectDecisionSavedButTheConfiguredTokenCould"),
          );
        } else {
          toast.done(request.decision === "selected" ? tProvider("providers.gitlab.projectSelected") : tProvider("providers.gitlab.projectMarkedOutOfScope"));
        }
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setDecidingProject(null));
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
        toast.done(tProvider("providers.gitlab.retrospectiveApprovalRecordedFor", { v0: request.mergeRequestIid }));
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setRetroOpen(false));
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
        toast.done(change.state === "cleared" ? tProvider("providers.common.cleared", { v0: label }) : tProvider("providers.common.saved", { v0: label }));
      },
      onError: (error) => {
        if (isAccessFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setEditingSetting(null));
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
        <PageFailure
          kind="load"
          headingLevel={2}
          title={tProvider("providers.gitlab.couldNotLoadTheGitLabConnection")}
          description={tProvider("providers.gitlab.theConnectionAndLatestResultsCouldNotBe")}
          onRetry={() => void connectionQuery.refetch()}
        />
      </Page>
    );
  }

  if (!status.configured) {
    return (
      <Page type="connection" mark={GITLAB_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="gitlab"
          labelledBy={headingId}
          access={effectiveAccess}
          consequence={tProvider("providers.gitlab.gitlabMergeRequestAndApprovalTestsCannotRun")}
        />
      </Page>
    );
  }

  const connection = status.connection;
  const connected = status.connected;
  const scheduleEnabled = connection?.scheduleEnabled ?? false;
  const intervalHours = connection?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = status.latestRun ? tProvider("providers.common.runAgain") : tProvider("providers.common.runNow");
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

  const headerActions = !canAdminister ? null : !connected ? (
    <>
      <Button
        label={connection ? tProvider("providers.gitlab.reconnectGitLab") : tProvider("providers.gitlab.connectGitLab")}
        variant="primary"
        isDisabled={anyMutating}
        onClick={() => openConnectDrawer(connection ? "reconnect" : "connect")}
      />
      <PageHeaderMenu label={tProvider("providers.gitlab.gitlabConnectionActions")} items={connectionHeaderLinks} />
    </>
  ) : (
    <>
      {!scheduleEnabled && (
        <Button
          label={tProvider("providers.common.enableSchedule")}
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
        label={tProvider("providers.gitlab.gitlabConnectionActions")}
        items={[
          {
            label: tProvider("providers.common.verifyConnection"),
            isDisabled: anyMutating,
            onClick: () => openConnectDrawer("verify"),
          },
          ...(scheduleEnabled ? [
            { label: tProvider("providers.common.editSchedule"), isDisabled: anyMutating, onClick: openScheduleDialog },
            {
              label: tProvider("providers.common.disableSchedule"),
              isDisabled: anyMutating,
              onClick: () => handleScheduleChange(intervalHours, false, false),
            },
          ] : []),
          {
            label: tProvider("providers.gitlab.tokenExpiryWarning"),
            isDisabled: anyMutating,
            onClick: openWarningDialog,
          },
          { type: "divider" as const },
          ...connectionHeaderLinks,
          { type: "divider" as const },
          {
            label: tProvider("providers.common.disconnect"),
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
    <ContentStack as="section" aria-label={tProvider("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={tProvider("providers.gitlab.instance")}>
          <MachineText>{connection.baseUrl}</MachineText>
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.schedule")}>
          {scheduleEnabled && connection.intervalHours ? intervalText(connection.intervalHours) : tProvider("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.latestRun")}>
          {runMutation.isPending
            ? <LifecycleText kind="connector_run" state="running" />
            : status.latestRun
              ? <DateText value={status.latestRun.finishedAt} withTime />
              : tProvider("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.nextRun")}>
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : !connected
              ? tProvider("providers.common.stopped")
              : tProvider("providers.common.notScheduled")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.gitlab.tokenExpiryWarning")}>
          {formatWarningDays(connection.tokenExpiryWarningDays)}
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
        mode={connectMode}
        connection={connection}
        busy={connectMutation.isPending}
        error={connectError}
        onSubmit={handleConnect}
        onClose={() => { setConnectMode(null); setConnectError(""); }}
      />

      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleEnabled}
          intervalHours={intervalHours}
          busy={scheduleMutation.isPending}
          error={scheduleError}
          subtitle={scheduleSubtitleText()}
          onSave={(hours) => handleScheduleChange(hours, true, true)}
          onClose={() => { setEditingSchedule(false); setScheduleError(""); }}
        />
      </OverlayPresence>

      <OverlayPresence value={editingWarning && connection ? connection : null}>
        {(activeConnection) => (
          <TokenExpiryWarningDialog
            currentDays={activeConnection.tokenExpiryWarningDays}
            busy={scheduleMutation.isPending}
            error={warningError}
            onSave={handleWarningChange}
            onClose={() => { setEditingWarning(false); setWarningError(""); }}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={tProvider("providers.gitlab.disconnectGitLab")}
          description={tProvider("providers.gitlab.theSealedGitLabTokenIsDeletedAndScheduled")}
          actionLabel={tProvider("providers.common.disconnect")}
          actionVariant="destructive"
          isBusy={disconnectMutation.isPending}
          error={disconnectError || undefined}
          onConfirm={handleDisconnect}
        />
      </OverlayPresence>

      <GitlabProjectDecisionDrawer
        project={decidingProject}
        busy={decideProjectMutation.isPending}
        error={decisionError}
        onSave={handleDecideProject}
        onClose={() => { setDecidingProject(null); setDecisionError(""); }}
      />

      <GitlabRetrospectiveApprovalDrawer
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
          <Region
            title={tProvider("providers.gitlab.instance")}
            description={tProvider("providers.gitlab.connectAGitLabInstanceToDiscoverGroupsAnd")}
          >
            <EmptyState
              variant="first-use"
              placement="region"
              hint={canAdminister
                ? tProvider("providers.gitlab.chooseConnectGitLabAboveToVerifyTheServer")
                : tProvider("providers.gitlab.askAWorkspaceAdministratorToConnectAGitLab")}
            >
              {tProvider("providers.gitlab.noGitLabInstanceConnected")}
            </EmptyState>
          </Region>

          <Region
            title={tProvider("providers.common.access")}
            description={tProvider("providers.gitlab.openComplianceReadsGitLabUsingTheServerManaged")}
          >
            <Rows aria-label={tProvider("providers.gitlab.gitlabAccess")}>
              {scopes.map((scope) => (
                <ListItem
                  key={scope}
                  label={<MachineText>{scope}</MachineText>}
                  description={scope === "read_api"
                    ? tProvider("providers.gitlab.readProjectsProtectedBranchesApprovalRulesAndMerge")
                    : tProvider("providers.gitlab.scopeReportedOnTheGitLabToken")}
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
            title={tProvider("providers.common.access")}
            description={tProvider("providers.gitlab.openComplianceReadsGitLabUsingTheServerManaged")}
          >
            <Facts placement="page" aria-label={tProvider("providers.gitlab.gitlabAccessDetails")}>
              <MetadataListItem label={tProvider("providers.common.connectedBy")}>
                <Person person={connection.connectedBy} secondary={<DateText value={connection.connectedAt} />} />
              </MetadataListItem>
              <MetadataListItem label={tProvider("providers.gitlab.token")}>
                {connection.tokenName ? <MachineText>{connection.tokenName}</MachineText> : tProvider("providers.gitlab.unnamedToken")}
              </MetadataListItem>
              <MetadataListItem label={tProvider("providers.gitlab.tokenExpires")}>
                {connection.tokenExpiresAt ? <DateText value={connection.tokenExpiresAt} /> : tProvider("providers.gitlab.noExpiryReported")}
              </MetadataListItem>
              <MetadataListItem label={tProvider("providers.gitlab.tlsTrust")}>
                {connection.hasPrivateCa ? tProvider("providers.gitlab.privateCABundleConfigured") : tProvider("providers.gitlab.systemRootCertificates")}
              </MetadataListItem>
            </Facts>
            {scopes.length > 0 && (
              <Rows aria-label={tProvider("providers.gitlab.gitlabAccess")}>
                {scopes.map((scope) => (
                  <ListItem
                    key={scope}
                    label={<MachineText>{scope}</MachineText>}
                    description={scope === "read_api"
                      ? tProvider("providers.gitlab.readProjectsProtectedBranchesApprovalRulesAndMerge")
                      : tProvider("providers.gitlab.scopeReportedOnTheGitLabToken")}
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
