import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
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
        toast.done("Azure DevOps connected");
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
      onSuccess: () => toast.done("Run started"),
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
        toast.done(enabled ? "Schedule saved" : "Schedule turned off");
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
          toast.done(confirmedOff ? "Auditing confirmation saved" : "Auditing confirmation cleared");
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
        toast.done("Azure DevOps disconnected");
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
        toast.done(request.decision === "selected" ? "Repository selected" : "Repository marked out of scope");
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
        toast.done("Retrospective approval recorded");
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
          ? "This value does not fit the setting."
          : "Could not save the setting.";
        if (fromDialog) setSettingError(message);
        else toast.failed(message);
      },
    });
  }, [emergencySettingMutation, toast]);

  if (load.kind === "unauthorized") {
    return (
      <Page type="connection" mark={AZURE_DEVOPS_MARK} actions={null}>
        <PageFailure
          kind="denied"
          announcement="status"
          headingLevel={2}
          title="Workspace administration required"
          description="Only an administrator can view or manage the Azure DevOps connection."
        />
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
          title="Could not load the Azure DevOps connection"
          description={
            load.status === 404
              ? "Azure DevOps is unavailable in this workspace."
              : "The connection and the latest result could not be read. Try again."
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
          consequence="Azure DevOps checks cannot run until the server administrator configures a credential file or managed identity for this workspace."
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
        <Button label="Connect Azure DevOps" variant="primary" onClick={openConnect} />
        <PageHeaderMenu
          label="Azure DevOps connection actions"
          items={connectionHeaderLinks}
        />
      </>
    );

    const unconnectedFacts = (
      <ContentStack as="section" aria-label="Connection">
        <Facts placement="page">
          <MetadataListItem label="Organisation">Not connected yet</MetadataListItem>
          <MetadataListItem label="Schedule">Off</MetadataListItem>
          <MetadataListItem label="Authentication">
            {view.configuredAuthKind ? AUTH_KIND_LABELS[view.configuredAuthKind] : "Server configured"}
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
        overlays={connectOverlay}
      >
        <Region
          title="Tests"
          description="Connect an Azure DevOps organisation to run these compliance checks."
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
  const runLabel = view.latestRun ? "Run again" : "Run now";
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
          label="Enable schedule"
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
        label="Azure DevOps connection actions"
        items={[
          ...(scheduleOn ? [
            {
              label: "Edit schedule",
              isDisabled: scheduleMutation.isPending || disconnected,
              onClick: openSchedule,
            },
            {
              label: "Disable schedule",
              isDisabled: scheduleMutation.isPending,
              onClick: () => handleScheduleChange(intervalHours, false, false),
            },
            { type: "divider" as const },
          ] : []),
          ...(!disconnected ? [
            { label: "Verify or change connection", onClick: openConnect },
            { label: "Auditing policy confirmation", onClick: openAuditing },
            { type: "divider" as const },
          ] : []),
          ...connectionHeaderLinks,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: "Reconnect", onClick: openConnect }]
            : [{
              label: "Disconnect",
              variant: "destructive" as const,
              isDisabled: disconnectMutation.isPending,
              onClick: () => {
                toast.clearFailures();
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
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
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Organisation">
          <MachineText>{details.organization}</MachineText>
        </MetadataListItem>
        <MetadataListItem label="Schedule">
          {scheduleOn ? intervalText(intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : view.latestRun
              ? <DateText value={view.latestRun.finishedAt} withTime />
              : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {details.nextRunAt
            ? <DateText value={details.nextRunAt} withTime />
            : disconnected
              ? "Stopped"
              : "Not scheduled"}
        </MetadataListItem>
        <MetadataListItem label="Authentication">
          {AUTH_KIND_LABELS[details.authKind]}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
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
          subtitle="Scheduled runs read the Azure DevOps organisation at this interval, in UTC, until you turn the schedule off."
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
          title="Disconnect Azure DevOps?"
          description="The sealed credential is wiped and scheduled runs stop. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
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
              applyEmergencySetting(activeSetting, { state: "operator", value }, `${activeSetting.label} saved`, true)}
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
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={
          view.latestRun === null
            ? running
              ? "The first run is in progress. Results appear here when it finishes."
              : scheduleOn
                ? "No result yet. The first scheduled run records results for the organisation."
                : "No result yet. Run now, or enable the schedule, to record results for the organisation."
            : "Latest results for the organisation and selected repositories. Open any test to inspect its history and test settings."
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
          applyEmergencySetting(setting, { state: "cleared" }, `${setting.label} cleared`, false);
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
