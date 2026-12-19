import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { connectionHeaderLinks, useCredentialChange } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ParameterValue, SettingChange, TestSetting } from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  AuditingPolicyDialog,
  ConnectDrawer,
  EmergencySettingDialog,
  RepositoryDecisionDrawer,
  RetrospectiveApprovalDrawer,
  type RetroApprovalInitialTarget,
} from "./AzureDevOpsOverlays";
import {
  AccessSection,
  EmergencyChangesSection,
  PageNotice,
  RepositoriesSection,
  TestsTable,
} from "./AzureDevOpsSections";
import {
  AUTH_KIND_LABELS,
  AZURE_DEVOPS_MARK,
  buildAzureDevOpsTestRows,
  connectErrorMessage,
  disconnectErrorMessage,
  filterEmergencyPullRequests,
  pickEmergencySettings,
  repositoryDecisionErrorMessage,
  retrospectiveApprovalError,
  runFailureDetails,
  runNowErrorMessage,
  scheduleErrorMessage,
  type RetroApprovalError,
} from "./model";
import type {
  AzureDevopsConnectionView,
  AzureDevopsConnectRequest,
  AzureDevopsRepository,
  AzureDevopsRepositoryDecisionRequest,
  AzureDevopsRetrospectiveApprovalRequest,
} from "./transport";
import { useAzureDevOpsConnection } from "./useAzureDevOpsConnection";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { PageUnavailable } from "../routes/ViewUnavailable";

type LoadState =
  | { kind: "unauthorized" }
  | { kind: "loading" }
  | { kind: "error"; status?: number }
  | { kind: "ready"; view: AzureDevopsConnectionView };

function isSessionFailure(error: unknown): boolean {
  return isAuthError(error);
}

/** The Azure DevOps Services organisation connected to this workspace: its tests, repositories, emergency changes and access. */
export default function AzureDevOpsConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "azure_devops");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();

  const [connecting, setConnecting] = useState(false);
  const [connectError, setConnectError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [editingAuditing, setEditingAuditing] = useState(false);
  const [auditingError, setAuditingError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const [decidingRepo, setDecidingRepo] = useState<AzureDevopsRepository | null>(null);
  const [repoDecisionError, setRepoDecisionError] = useState("");
  const [recordingApproval, setRecordingApproval] = useState<RetroApprovalInitialTarget | null>(null);
  const [approvalError, setApprovalError] = useState<RetroApprovalError | null>(null);
  const [editingSetting, setEditingSetting] = useState<TestSetting | null>(null);
  const [settingError, setSettingError] = useState("");

  const {
    canAdminister,
    canReadTests,
    canChangeSettings,
    connectionQuery,
    emergencyRuleQuery,
    refreshConnection,
    refreshEmergencyRule,
    connectMutation,
    disconnectMutation,
    runNowMutation,
    scheduleMutation,
    repositoryDecisionMutation,
    retrospectiveApprovalMutation,
    emergencySettingMutation,
  } = useAzureDevOpsConnection(access);
  const credentials = useCredentialChange(access, "azure_devops", canAdminister && Boolean(connectionQuery.data?.connection && !connectionQuery.data.connection.disconnected));

  const load: LoadState = !canAdminister
    ? { kind: "unauthorized" }
    : connectionQuery.data
      ? { kind: "ready", view: connectionQuery.data }
      : connectionQuery.isError && !connectionQuery.isFetching
        ? {
          kind: "error",
          status: connectionQuery.error instanceof ApiError ? connectionQuery.error.status : undefined,
        }
        : { kind: "loading" };

  const openConnect = useCallback(() => {
    toast.clearFailures();
    setConnectError("");
    setConnecting(true);
  }, [toast]);

  const handleConnect = useCallback((request: AzureDevopsConnectRequest) => {
    setConnectError("");
    connectMutation.mutate(request, {
      onSuccess: () => {
        setConnecting(false);
        toast.done(t("providers.azureDevops.azureDevOpsConnected"));
      },
      onError: (error) => {
        if (isSessionFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setConnecting(false));
          return;
        }
        setConnectError(connectErrorMessage(error));
      },
    });
  }, [connectMutation, toast]);

  const handleRunNow = useCallback(() => {
    runNowMutation.mutate(undefined, {
      onSuccess: () => toast.done(t("providers.common.runStarted")),
      onError: (error) => {
        if (isSessionFailure(error)) return;
        const message = runNowErrorMessage(error);
        toast.failed(message, {
          retry: error instanceof ApiError && error.status === 409 ? undefined : handleRunNow,
        });
        refreshConnection();
      },
    });
  }, [runNowMutation, refreshConnection, toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const handleScheduleChange = useCallback((intervalHours: number, enabled: boolean, fromDialog: boolean) => {
    setScheduleError("");
    scheduleMutation.mutate({ intervalHours, enabled }, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isSessionFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setEditingSchedule(false));
          return;
        }
        const message = scheduleErrorMessage(error);
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refreshConnection();
      },
    });
  }, [scheduleMutation, refreshConnection, toast]);

  const openAuditing = useCallback(() => {
    toast.clearFailures();
    setAuditingError("");
    setEditingAuditing(true);
  }, [toast]);

  const handleAuditingSave = useCallback((
    confirmedOff: boolean,
    currentEnabled: boolean,
    currentIntervalHours: number,
  ) => {
    setAuditingError("");
    scheduleMutation.mutate(
      {
        enabled: currentEnabled,
        intervalHours: currentIntervalHours,
        auditingPolicyConfirmed: confirmedOff ? "off" : null,
      },
      {
        onSuccess: () => {
          setEditingAuditing(false);
          toast.done(confirmedOff ? t("providers.azureDevops.auditingConfirmationSaved") : t("providers.azureDevops.auditingConfirmationCleared"));
        },
        onError: (error) => {
          if (isSessionFailure(error)) {
            // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
            stopUnlessDeferred(() => setEditingAuditing(false));
            return;
          }
          setAuditingError(scheduleErrorMessage(error));
          refreshConnection();
        },
      },
    );
  }, [scheduleMutation, refreshConnection, toast]);

  const handleDisconnect = useCallback(() => {
    setDisconnectError("");
    disconnectMutation.mutate(undefined, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done(t("providers.azureDevops.azureDevOpsDisconnected"));
      },
      onError: (error) => {
        if (isSessionFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setConfirmingDisconnect(false));
          return;
        }
        setDisconnectError(disconnectErrorMessage(error));
        refreshConnection();
      },
    });
  }, [disconnectMutation, refreshConnection, toast]);

  const handleRepositoryDecision = useCallback((
    repository: AzureDevopsRepository,
    request: AzureDevopsRepositoryDecisionRequest,
  ) => {
    setRepoDecisionError("");
    repositoryDecisionMutation.mutate({ repositoryId: repository.repositoryId, request }, {
      onSuccess: () => {
        setDecidingRepo(null);
        toast.done(request.decision === "selected" ? t("providers.common.repositorySelected") : t("providers.common.repositoryMarkedOutOfScope"));
      },
      onError: (error) => {
        if (isSessionFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setDecidingRepo(null));
          return;
        }
        setRepoDecisionError(repositoryDecisionErrorMessage(error));
        refreshConnection();
      },
    });
  }, [repositoryDecisionMutation, refreshConnection, toast]);

  const handleRecordApproval = useCallback((request: AzureDevopsRetrospectiveApprovalRequest) => {
    setApprovalError(null);
    retrospectiveApprovalMutation.mutate(request, {
      onSuccess: () => {
        setRecordingApproval(null);
        toast.done(t("providers.common.retrospectiveApprovalRecorded"));
      },
      onError: (error) => {
        if (isSessionFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setRecordingApproval(null));
          return;
        }
        setApprovalError(retrospectiveApprovalError(error));
        refreshConnection();
      },
    });
  }, [retrospectiveApprovalMutation, refreshConnection, toast]);

  const applyEmergencySetting = useCallback((
    setting: TestSetting,
    change: SettingChange,
    doneMessage: string,
    fromDialog: boolean,
  ) => {
    setSettingError("");
    emergencySettingMutation.mutate({ key: setting.key, change }, {
      onSuccess: () => {
        setEditingSetting(null);
        toast.done(doneMessage);
      },
      onError: (error) => {
        if (isSessionFailure(error)) {
          // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
          stopUnlessDeferred(() => setEditingSetting(null));
          return;
        }
        const message = error instanceof ApiError && error.status === 400
          ? t("providers.common.thisValueDoesNotFitTheSetting")
          : t("providers.azureDevops.couldNotSaveTheSetting");
        if (fromDialog) setSettingError(message);
        else toast.failed(message);
      },
    });
  }, [emergencySettingMutation, toast]);

  if (load.kind === "unauthorized") {
    return (
      <Page type="connection" mark={AZURE_DEVOPS_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (load.kind === "loading") return <WorkspacePending view="azure-devops" />;

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={AZURE_DEVOPS_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.azureDevops.couldNotLoadTheAzureDevOpsConnection")}
          description={
            load.status === 404
              ? t("providers.azureDevops.azureDevOpsIsUnavailableInThisWorkspace")
              : t("providers.common.theConnectionAndTheLatestResultCouldNot2")
          }
          onRetry={load.status === 404 ? undefined : refreshConnection}
        />
      </Page>
    );
  }

  const { view } = load;

  if (!view.configured) {
    return (
      <Page type="connection" mark={AZURE_DEVOPS_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="azure_devops"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.azureDevops.azureDevOpsChecksCannotRunUntilAnAdministrator")}
        />
      </Page>
    );
  }

  const details = view.connection;

  // Configured on the server, not yet connected to an Azure DevOps organisation.
  if (!details) {
    const testRows = buildAzureDevOpsTestRows(view.tests, null);
    const unconnectedActions = (
      <>
        <Button label={t("providers.azureDevops.connectAzureDevOps")} variant="primary" onClick={openConnect} />
        <PageHeaderMenu
          label={t("providers.azureDevops.azureDevOpsConnectionActions")}
          items={[...connectionHeaderLinks, ...removal.items(true, true)]}
        />
      </>
    );

    const unconnectedFacts = (
      <ContentStack as="section" aria-label={t("providers.common.connection")}>
        <Facts placement="page">
          <MetadataListItem label={t("providers.azureDevops.organisation")}>{t("providers.azureDevops.notConnectedYet")}</MetadataListItem>
          <MetadataListItem label={t("providers.common.schedule")}>{t("providers.common.off")}</MetadataListItem>
          <MetadataListItem label={t("providers.azureDevops.authentication")}>
            {view.configuredAuthKind ? AUTH_KIND_LABELS[view.configuredAuthKind] : t("providers.azureDevops.serverConfigured")}
          </MetadataListItem>
        </Facts>
      </ContentStack>
    );

    const connectOverlay = (
      <OverlayPresence value={connecting}>
        <ConnectDrawer
          isOpen
          authKind={view.configuredAuthKind}
          current={null}
          busy={connectMutation.isPending}
          error={connectError}
          onSubmit={handleConnect}
          onClose={() => setConnecting(false)}
        />
      </OverlayPresence>
    );

    return (
      <Page
        type="connection"
        mark={AZURE_DEVOPS_MARK}
        status={<ConnectorHealthText state="not_configured" />}
        actions={unconnectedActions}
        facts={unconnectedFacts}
        overlays={<>{connectOverlay}{removal.dialog}</>}
      >
        <Region
          title={t("providers.common.tests")}
          description={t("providers.azureDevops.connectAnAzureDevOpsOrganisationToRunThese")}
        >
          <TestsTable rows={testRows} running={false} />
        </Region>

        <AccessSection scopes={view.scopes} auditingConfirmedOff={false} />
      </Page>
    );
  }

  const { running, disconnected, schedule } = details;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = view.latestRun ? t("providers.common.runAgain") : t("providers.common.runNow");
  const testRows = buildAzureDevOpsTestRows(view.tests, view.latestRun);
  const emergencyPrs = filterEmergencyPullRequests(view.latestRun);
  const emergencySettings = pickEmergencySettings(emergencyRuleQuery.data?.settings ?? []);
  const settingsState: "loading" | "error" | "ready" = emergencyRuleQuery.data
    ? "ready"
    : emergencyRuleQuery.isError && !emergencyRuleQuery.isFetching
      ? "error"
      : "loading";

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={scheduleMutation.isPending || disconnected}
          onClick={openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={runNowMutation.isPending || running}
        isDisabled={runNowMutation.isPending || running || disconnected}
        onClick={handleRunNow}
      />
      <PageHeaderMenu
        label={t("providers.azureDevops.azureDevOpsConnectionActions")}
        items={[
          ...(scheduleOn ? [
            {
              label: t("providers.common.editSchedule"),
              isDisabled: scheduleMutation.isPending || disconnected,
              onClick: openSchedule,
            },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: scheduleMutation.isPending,
              onClick: () => handleScheduleChange(intervalHours, false, false),
            },
            { type: "divider" as const },
          ] : []),
          ...(!disconnected ? [
            { label: t("providers.azureDevops.verifyOrChangeConnection"), onClick: openConnect },
            { label: t("providers.azureDevops.auditingPolicyConfirmation"), onClick: openAuditing },
            { type: "divider" as const },
          ] : []),
          ...credentials.items,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: t("providers.common.reconnect"), onClick: openConnect }]
            : [{
              label: t("providers.common.disconnect"),
              variant: "destructive" as const,
              isDisabled: disconnectMutation.isPending,
              onClick: () => {
                toast.clearFailures();
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
          ...removal.items(disconnected),
        ]}
      />
    </>
  );

  const notice = (
    <PageNotice
      connection={details}
      failure={runFailureDetails(view.latestRun?.failure ?? null)}
      notCoveredCount={view.notCovered.length}
      refreshFailure={
        connectionQuery.isRefetchError
          ? { loadedAt: new Date(connectionQuery.dataUpdatedAt).toISOString(), retry: refreshConnection }
          : null
      }
      canReconnect={!connectMutation.isPending}
      onReconnect={openConnect}
    />
  );

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.azureDevops.organisation")}>
          <MachineText>{details.organization}</MachineText>
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {scheduleOn ? intervalText(intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : view.latestRun
              ? <DateText value={view.latestRun.finishedAt} withTime />
              : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {details.nextRunAt
            ? <DateText value={details.nextRunAt} withTime />
            : disconnected
              ? t("providers.common.stopped")
              : t("providers.common.notScheduled")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.azureDevops.authentication")}>
          {AUTH_KIND_LABELS[details.authKind]}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {removal.dialog}
      {credentials.isOpen && <ConnectorConnect provider="azure_devops" access={access} onReplacementClose={credentials.close} />}
      <OverlayPresence value={connecting ? details : null}>
        {(activeDetails) => (
          <ConnectDrawer
            isOpen
            authKind={view.configuredAuthKind ?? activeDetails.authKind}
            current={activeDetails}
            busy={connectMutation.isPending}
            error={connectError}
            onSubmit={handleConnect}
            onClose={() => setConnecting(false)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={scheduleMutation.isPending}
          error={scheduleError}
          subtitle={t("providers.azureDevops.scheduledRunsReadTheAzureDevOpsOrganisationAt")}
          onSave={(hours) => handleScheduleChange(hours, true, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={editingAuditing}>
        <AuditingPolicyDialog
          confirmedOff={details.auditingPolicyConfirmed === "off"}
          busy={scheduleMutation.isPending}
          error={auditingError}
          onSave={(confirmedOff) => handleAuditingSave(confirmedOff, scheduleOn, intervalHours)}
          onClose={() => setEditingAuditing(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.azureDevops.disconnectAzureDevOps")}
          description={t("providers.azureDevops.theSealedCredentialIsWipedAndScheduledRuns")}
          actionLabel={t("providers.common.disconnect")}
          actionVariant="destructive"
          isBusy={disconnectMutation.isPending}
          error={disconnectError || undefined}
          onConfirm={handleDisconnect}
        />
      </OverlayPresence>

      <OverlayPresence value={decidingRepo}>
        {(activeRepo) => (
          <RepositoryDecisionDrawer
            key={activeRepo.repositoryId}
            repository={activeRepo}
            busy={repositoryDecisionMutation.isPending}
            error={repoDecisionError}
            onSubmit={(request) => handleRepositoryDecision(activeRepo, request)}
            onClose={() => setDecidingRepo(null)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={recordingApproval}>
        {(activeApproval) => (
          <RetrospectiveApprovalDrawer
            key={`${activeApproval.repositoryId ?? "any"}:${activeApproval.pullRequestId ?? "new"}`}
            isOpen
            repositories={view.repositories}
            initial={activeApproval}
            busy={retrospectiveApprovalMutation.isPending}
            error={approvalError}
            onSubmit={handleRecordApproval}
            onClose={() => setRecordingApproval(null)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={editingSetting}>
        {(activeSetting) => (
          <EmergencySettingDialog
            key={activeSetting.key}
            setting={activeSetting}
            busy={emergencySettingMutation.isPending}
            error={settingError}
            onSave={(value: ParameterValue) =>
              applyEmergencySetting(activeSetting, { state: "operator", value }, t("providers.common.saved", { v0: activeSetting.label }), true)}
            onClose={() => setEditingSetting(null)}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="connection"
      mark={AZURE_DEVOPS_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : view.health} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <Region
        isDescriptionShown
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={
          view.latestRun === null
            ? running
              ? t("providers.common.theFirstRunIsInProgressResultsAppear")
              : scheduleOn
                ? t("providers.azureDevops.noResultYetTheFirstScheduledRunRecords")
                : t("providers.azureDevops.noResultYetRunNowOrEnableThe")
            : t("providers.azureDevops.latestResultsForTheOrganisationAndSelectedRepositories")
        }
      >
        <TestsTable rows={testRows} running={running} />
      </Region>

      <RepositoriesSection
        repositories={view.repositories}
        notCovered={view.notCovered}
        canDecide={!disconnected}
        busy={repositoryDecisionMutation.isPending}
        onDecide={(repo) => {
          toast.clearFailures();
          setRepoDecisionError("");
          setDecidingRepo(repo);
        }}
      />

      <EmergencyChangesSection
        canReadSettings={canReadTests}
        canChangeSettings={canChangeSettings}
        settingsState={settingsState}
        settings={emergencySettings}
        settingsBusy={emergencySettingMutation.isPending}
        onRetrySettings={refreshEmergencyRule}
        onEditSetting={(setting) => {
          toast.clearFailures();
          setSettingError("");
          setEditingSetting(setting);
        }}
        onClearSetting={(setting) => {
          toast.clearFailures();
          applyEmergencySetting(setting, { state: "cleared" }, t("providers.common.cleared", { v0: setting.label }), false);
        }}
        emergencyPrs={emergencyPrs}
        canRecordApproval={!disconnected}
        hasRepositories={view.repositories.length > 0}
        onOpenApproval={(target) => {
          toast.clearFailures();
          setApprovalError(null);
          setRecordingApproval(target ?? {});
        }}
      />

      <AccessSection
        scopes={view.scopes}
        auditingConfirmedOff={details.auditingPolicyConfirmed === "off"}
      />
    </Page>
  );
}
