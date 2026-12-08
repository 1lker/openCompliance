import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { SettingChange, TestSetting } from "../test-catalog/settings";
import { useIsNarrow } from "../ui/breakpoints";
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
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import {
  BitbucketEmergencySettingsSection,
  BitbucketRetrospectiveApprovalsSection,
  RetrospectiveApprovalDrawer,
} from "./BitbucketEmergencySection";
import {
  BitbucketManualEvidenceSection,
  ManualEvidenceDrawer,
} from "./BitbucketManualEvidenceSection";
import {
  BitbucketRepositoriesSection,
  RepositoryDecisionDrawer,
} from "./BitbucketRepositoriesSection";
import { BitbucketTestsSection } from "./BitbucketTestsSection";
import { ConnectWorkspaceDrawer } from "./ConnectWorkspaceDrawer";
import {
  RUN_FAILURES,
  connectErrorMessage,
  disconnectErrorMessage,
  effectiveHealth,
  manualEvidenceErrorMessage,
  repositoryDecisionErrorMessage,
  retrospectiveApprovalError,
  scheduleErrorMessage,
  type BitbucketConnectRequest,
  type BitbucketConnectionView,
  type BitbucketDecideRepositoryRequest,
  type BitbucketManualEvidenceRequest,
  type BitbucketRepositoryView,
  type BitbucketRetrospectiveApprovalRequest,
} from "./transport";
import { useBitbucketConnection } from "./useBitbucketConnection";

const BITBUCKET_MARK = { kind: "connector", id: "bitbucket" } as const;

function PageNotice({
  view,
  refreshFailure,
}: {
  view: BitbucketConnectionView;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
}) {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Bitbucket Cloud data could not be refreshed"
        description={<>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />}
      />
    );
  }
  if (view.connection && !view.connection.connected) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Bitbucket Cloud is disconnected"
        description="Scheduled runs are stopped and the stored token has been wiped. Earlier runs, checks, and receipts remain readable. Reconnect a workspace to collect again."
      />
    );
  }
  if (view.latestRun?.failure) {
    const failure = RUN_FAILURES[view.latestRun.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (view.connection?.connected && view.notCovered.length > 0) {
    const count = view.notCovered.length;
    return (
      <Banner
        status="warning"
        role="status"
        title={`${count} ${count === 1 ? "repository needs" : "repositories need"} a scope decision`}
        description="Decide every undecided, renamed, or unlisted repository so in-scope repository coverage can pass."
      />
    );
  }
  return null;
}

/**
 * Bitbucket Cloud connection page (DESIGN.md Pattern 18, LAYOUT-SPEC §2 Connection page frame).
 * Covers connect/verify/disconnect, scheduled & on-demand collection runs, repository scope &
 * production-branch decisions, emergency-change settings, retrospective approvals, manual
 * evidence, tests, and required API scopes.
 */
export default function BitbucketConnection({ access }: { access: WorkspaceAccess }) {
  const headingId = useId();
  const toast = useActionToast();
  const narrow = useIsNarrow();

  const [connecting, setConnecting] = useState(false);
  const [connectError, setConnectError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const [decidingRepo, setDecidingRepo] = useState<BitbucketRepositoryView | null>(null);
  const [decideError, setDecideError] = useState("");
  const [recordingRetro, setRecordingRetro] = useState(false);
  const [retroRepoUuid, setRetroRepoUuid] = useState<string | undefined>(undefined);
  const [retroError, setRetroError] = useState("");
  const [retroApproverError, setRetroApproverError] = useState("");
  const [recordingManual, setRecordingManual] = useState(false);
  const [manualRepoUuid, setManualRepoUuid] = useState<string | undefined>(undefined);
  const [manualError, setManualError] = useState("");

  const {
    load,
    canAdminister,
    emergencyState,
    refreshFailure,
    refreshAll,
    refreshConnection,
    runNow,
    disableSchedule,
    connectMutation,
    disconnectMutation,
    runMutation,
    scheduleMutation,
    repositoryDecisionMutation,
    retrospectiveApprovalMutation,
    manualEvidenceMutation,
    emergencySettingMutation,
  } = useBitbucketConnection(access);

  const openConnect = useCallback(() => {
    toast.clearFailures();
    setConnectError("");
    setConnecting(true);
  }, [toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const openDecideRepo = useCallback((repository: BitbucketRepositoryView) => {
    toast.clearFailures();
    setDecideError("");
    setDecidingRepo(repository);
  }, [toast]);

  const openRecordRetro = useCallback((repository?: BitbucketRepositoryView) => {
    toast.clearFailures();
    setRetroError("");
    setRetroApproverError("");
    setRetroRepoUuid(repository?.repositoryUuid);
    setRecordingRetro(true);
  }, [toast]);

  const openRecordManual = useCallback((repository?: BitbucketRepositoryView) => {
    toast.clearFailures();
    setManualError("");
    setManualRepoUuid(repository?.repositoryUuid);
    setRecordingManual(true);
  }, [toast]);

  const handleConnect = useCallback((input: BitbucketConnectRequest) => {
    setConnectError("");
    connectMutation.mutate(input, {
      onSuccess: () => setConnecting(false),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setConnectError(connectErrorMessage(error));
      },
    });
  }, [connectMutation]);

  const handleDisconnect = useCallback(() => {
    setDisconnectError("");
    disconnectMutation.mutate(undefined, {
      onSuccess: () => setConfirmingDisconnect(false),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setDisconnectError(disconnectErrorMessage(error));
        refreshConnection();
      },
    });
  }, [disconnectMutation, refreshConnection]);

  const handleSaveSchedule = useCallback((intervalHours: number) => {
    setScheduleError("");
    scheduleMutation.mutate(
      { scheduleEnabled: true, intervalHours },
      {
        onSuccess: () => {
          setEditingSchedule(false);
          toast.done("Schedule saved");
        },
        onError: (error) => {
          if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
          setScheduleError(scheduleErrorMessage(error));
          refreshConnection();
        },
      },
    );
  }, [scheduleMutation, toast, refreshConnection]);

  const handleDecideRepository = useCallback((repository: BitbucketRepositoryView, input: BitbucketDecideRepositoryRequest) => {
    setDecideError("");
    repositoryDecisionMutation.mutate(
      { repositoryUuid: repository.repositoryUuid, input },
      {
        onSuccess: () => {
          setDecidingRepo(null);
          toast.done(input.decision === "selected" ? "Repository selected" : "Repository marked out of scope");
        },
        onError: (error) => {
          if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
          setDecideError(repositoryDecisionErrorMessage(error));
          refreshConnection();
        },
      },
    );
  }, [repositoryDecisionMutation, toast, refreshConnection]);

  const handleRecordRetro = useCallback((input: BitbucketRetrospectiveApprovalRequest) => {
    setRetroError("");
    setRetroApproverError("");
    retrospectiveApprovalMutation.mutate(input, {
      onSuccess: () => setRecordingRetro(false),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        const parsed = retrospectiveApprovalError(error);
        if (parsed.field === "approver") {
          setRetroApproverError(parsed.message);
        } else {
          setRetroError(parsed.message);
        }
      },
    });
  }, [retrospectiveApprovalMutation]);

  const handleRecordManual = useCallback((input: BitbucketManualEvidenceRequest) => {
    setManualError("");
    manualEvidenceMutation.mutate(input, {
      onSuccess: () => setRecordingManual(false),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setManualError(manualEvidenceErrorMessage(error));
      },
    });
  }, [manualEvidenceMutation]);

  const handleChangeEmergencySetting = useCallback(async (
    setting: TestSetting,
    change: SettingChange,
    doneMessage: string,
    fromDialog: boolean,
  ): Promise<string | null> => {
    try {
      await emergencySettingMutation.mutateAsync({ key: setting.key, change });
      toast.done(doneMessage);
      return null;
    } catch (error) {
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
        return null;
      }
      const message = error instanceof ApiError && error.status === 400
        ? "This value does not fit the setting."
        : "Could not save the setting. Try again.";
      if (fromDialog) return message;
      toast.failed(message);
      return null;
    }
  }, [emergencySettingMutation, toast]);

  if (load.kind === "loading") return <WorkspacePending view="bitbucket" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={BITBUCKET_MARK} actions={null}>
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>Bitbucket Cloud is not available</Heading>}
          description="The Bitbucket Cloud connector is unavailable in public demo mode."
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={BITBUCKET_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the Bitbucket Cloud connection</Heading>}
          description="The connection and the latest result could not be read. Try again."
          endContent={<Button label="Retry" onClick={refreshAll} />}
        />
      </Page>
    );
  }

  const { view } = load;

  if (!view.configured) {
    return (
      <Page type="connection" mark={BITBUCKET_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="Bitbucket Cloud"
          labelledBy={headingId}
          access={access}
          consequence="Bitbucket Cloud checks cannot run until the server administrator configures the Bitbucket Cloud workspace and scoped API token file on the server."
        />
      </Page>
    );
  }

  const details = view.connection;
  const isConnected = details?.connected ?? false;
  const isDisconnected = details !== null && !details.connected;
  const scheduleOn = isConnected && (details?.scheduleEnabled ?? false);
  const intervalHours = details?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = view.latestRun ? "Run again" : "Run now";

  const headerActions = canAdminister ? (
    <>
      {!isConnected ? (
        <Button
          label={isDisconnected ? "Reconnect workspace" : "Connect workspace"}
          variant="primary"
          isDisabled={connectMutation.isPending}
          onClick={openConnect}
        />
      ) : (
        <>
          {!scheduleOn && (
            <Button
              label="Enable schedule"
              variant="secondary"
              isDisabled={scheduleMutation.isPending}
              onClick={openSchedule}
            />
          )}
          <Button
            label={runLabel}
            variant="secondary"
            isLoading={runMutation.isPending}
            isDisabled={runMutation.isPending}
            onClick={runNow}
          />
        </>
      )}
      <PageHeaderMenu
        label="Bitbucket Cloud connection actions"
        items={[
          ...(isConnected && scheduleOn
            ? [
              { label: "Edit schedule", isDisabled: scheduleMutation.isPending, onClick: openSchedule },
              { label: "Disable schedule", isDisabled: scheduleMutation.isPending, onClick: disableSchedule },
              { type: "divider" as const },
            ]
            : []),
          ...(isConnected
            ? [{ label: "Verify or update workspace", isDisabled: connectMutation.isPending, onClick: openConnect }]
            : []),
          { label: "Open Setup check", href: views["setup-check"].href },
          { label: "Manage connectors", href: views.connectors.href },
          ...(isConnected
            ? [
              { type: "divider" as const },
              {
                label: "Disconnect",
                variant: "destructive" as const,
                isDisabled: disconnectMutation.isPending,
                onClick: () => {
                  setDisconnectError("");
                  setConfirmingDisconnect(true);
                },
              },
            ]
            : []),
        ]}
      />
    </>
  ) : null;

  const facts = (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Workspace">
          {details ? <MachineText>{details.bbWorkspace}</MachineText> : "Not connected"}
        </MetadataListItem>
        <MetadataListItem label="Schedule">
          {scheduleOn && details?.intervalHours ? intervalText(details.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {view.latestRun ? <DateText value={view.latestRun.finishedAt} withTime /> : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {isConnected && details?.nextDueAt
            ? <DateText value={details.nextDueAt} withTime />
            : isDisconnected
              ? "Stopped"
              : "Not scheduled"}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const decidingNotCovered = decidingRepo
    ? view.notCovered.find((item) => item.repositoryUuid === decidingRepo.repositoryUuid)
    : undefined;

  const overlays = (
    <>
      {connecting && canAdminister && (
        <ConnectWorkspaceDrawer
          key={details?.bbWorkspace ?? "new"}
          existing={details}
          busy={connectMutation.isPending}
          error={connectError}
          onConnect={handleConnect}
          onClose={() => setConnecting(false)}
        />
      )}

      {editingSchedule && canAdminister && isConnected && (
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={scheduleMutation.isPending}
          error={scheduleError}
          subtitle="Scheduled runs collect Bitbucket Cloud workspace and repository evidence at this interval, in UTC, until you turn the schedule off."
          onSave={handleSaveSchedule}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && canAdminister && isConnected && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Bitbucket Cloud?"
          description="The stored API token is wiped and scheduled runs stop immediately. Every earlier run, check, and receipt stays readable and exportable. Reconnect here to collect again."
          actionLabel="Disconnect"
          actionVariant="destructive"
          isBusy={disconnectMutation.isPending}
          error={disconnectError || undefined}
          onConfirm={handleDisconnect}
        />
      )}

      {decidingRepo && canAdminister && isConnected && (
        <RepositoryDecisionDrawer
          key={decidingRepo.repositoryUuid}
          repository={decidingRepo}
          notCovered={decidingNotCovered}
          busy={repositoryDecisionMutation.isPending}
          error={decideError}
          onSave={(input) => handleDecideRepository(decidingRepo, input)}
          onClose={() => setDecidingRepo(null)}
        />
      )}

      {recordingRetro && canAdminister && isConnected && view.repositories.length > 0 && (
        <RetrospectiveApprovalDrawer
          key={retroRepoUuid ?? "retro-new"}
          repositories={view.repositories}
          initialRepositoryUuid={retroRepoUuid}
          busy={retrospectiveApprovalMutation.isPending}
          error={retroError}
          approverServerError={retroApproverError || undefined}
          onSave={handleRecordRetro}
          onClose={() => setRecordingRetro(false)}
        />
      )}

      {recordingManual && canAdminister && isConnected && details && (
        <ManualEvidenceDrawer
          key={manualRepoUuid ?? "manual-new"}
          bbWorkspace={details.bbWorkspace}
          repositories={view.repositories}
          initialRepositoryUuid={manualRepoUuid}
          busy={manualEvidenceMutation.isPending}
          error={manualError}
          onSave={handleRecordManual}
          onClose={() => setRecordingManual(false)}
        />
      )}
    </>
  );

  return (
    <Page
      type="connection"
      mark={BITBUCKET_MARK}
      status={<ConnectorHealthText state={effectiveHealth(view)} />}
      actions={headerActions}
      notice={<PageNotice view={view} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      {!details && (
        <Region
          title="Workspace"
          description="Connect a Bitbucket Cloud workspace to discover repositories and run compliance tests."
        >
          <EmptyState
            headingLevel={3}
            isCompact
            title="No Bitbucket Cloud workspace connected"
            description={
              canAdminister
                ? "Choose Connect workspace above to verify the server token file and sync repositories."
                : "Ask a workspace administrator to connect a Bitbucket Cloud workspace."
            }
          />
        </Region>
      )}

      <BitbucketTestsSection
        latestRun={view.latestRun}
        connected={isConnected}
        scheduleEnabled={scheduleOn}
      />

      {(details !== null || view.repositories.length > 0) && (
        <BitbucketRepositoriesSection
          repositories={view.repositories}
          notCovered={view.notCovered}
          canManage={canAdminister && isConnected}
          busy={repositoryDecisionMutation.isPending}
          onDecide={openDecideRepo}
          onRecordRetrospectiveApproval={openRecordRetro}
          onRecordManualEvidence={openRecordManual}
        />
      )}

      <BitbucketEmergencySettingsSection
        state={emergencyState}
        busy={emergencySettingMutation.isPending}
        onChangeSetting={handleChangeEmergencySetting}
      />

      {(details !== null || view.retrospectiveApprovals.length > 0) && (
        <BitbucketRetrospectiveApprovalsSection
          approvals={view.retrospectiveApprovals}
          repositories={view.repositories}
          canRecord={canAdminister}
          connected={isConnected}
          onOpenRecord={() => openRecordRetro()}
        />
      )}

      {(details !== null || view.manualEvidence.length > 0) && (
        <BitbucketManualEvidenceSection
          records={view.manualEvidence}
          canRecord={canAdminister}
          connected={isConnected}
          onOpenRecord={() => openRecordManual()}
        />
      )}

      <Region
        title="Access"
        description="The narrowest Bitbucket Cloud API scopes the connector requires. Open Compliance issues GET requests only; no repository or workspace admin scope is requested."
      >
        {details?.accountEmail && (
          <Facts placement="page">
            <MetadataListItem label="Account">
              <MachineText>{details.accountEmail}</MachineText>
            </MetadataListItem>
          </Facts>
        )}
        <Rows aria-label="Bitbucket Cloud access">
          {view.requiredScopes.map((scope) => {
            const accessMode = (
              <Text type="supporting" color="secondary">
                {scope.scope === "read:pullrequest:bitbucket"
                  ? "GET only (scope permits PR comments)"
                  : "Read-only"}
              </Text>
            );
            return (
              <ListItem
                key={scope.scope}
                label={<MachineText>{scope.scope}</MachineText>}
                description={(
                  <TightStack>
                    <Text color="secondary">{scope.reason}</Text>
                    {narrow && accessMode}
                  </TightStack>
                )}
                endContent={narrow ? undefined : accessMode}
              />
            );
          })}
        </Rows>
      </Region>
    </Page>
  );
}
