import { connectorCount } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { SettingChange, TestSetting } from "../test-catalog/settings";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  EmptyState,
  Facts,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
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
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";

const BITBUCKET_MARK = { kind: "connector", id: "bitbucket" } as const;

function PageNotice({
  view,
  refreshFailure,
}: {
  view: BitbucketConnectionView;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.bitbucket.bitbucketCloudDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt}
        onRetry={refreshFailure.retry}
      />
    );
  }
  if (view.connection && !view.connection.connected) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.bitbucket.bitbucketCloudIsDisconnected2")}
        description={t("providers.bitbucket.scheduledRunsAreStoppedAndTheStoredToken")}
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
        title={t("providers.bitbucket.needsScope", { count, amount: connectorCount(count) })}
        description={t("providers.bitbucket.decideEveryUndecidedRenamedOrUnlistedRepositorySo")}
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
  const removal = useConnectionRemoval(access, "bitbucket");
  const { t } = useTranslation("evidence-connectors");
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
  const credentials = useCredentialChange(access, "bitbucket", canAdminister && load.kind === "ready" && Boolean(load.view.connection?.connected));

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
        if (isAuthError(error)) return;
        setConnectError(connectErrorMessage(error));
      },
    });
  }, [connectMutation]);

  const handleDisconnect = useCallback(() => {
    setDisconnectError("");
    disconnectMutation.mutate(undefined, {
      onSuccess: () => setConfirmingDisconnect(false),
      onError: (error) => {
        if (isAuthError(error)) return;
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
          toast.done(t("providers.common.scheduleSaved"));
        },
        onError: (error) => {
          if (isAuthError(error)) return;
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
          toast.done(input.decision === "selected" ? t("providers.common.repositorySelected") : t("providers.common.repositoryMarkedOutOfScope"));
        },
        onError: (error) => {
          if (isAuthError(error)) return;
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
        if (isAuthError(error)) return;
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
        if (isAuthError(error)) return;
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
      if (isAuthError(error)) {
        return null;
      }
      const message = error instanceof ApiError && error.status === 400
        ? t("providers.common.thisValueDoesNotFitTheSetting")
        : t("providers.common.couldNotSaveTheSettingTryAgain");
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
          title={<Heading level={2}>{t("providers.bitbucket.bitbucketCloudIsNotAvailable")}</Heading>}
          description={t("providers.bitbucket.theBitbucketCloudConnectorIsUnavailableInPublic")}
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={BITBUCKET_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.bitbucket.couldNotLoadTheBitbucketCloudConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultCouldNot2")}
          onRetry={refreshAll}
        />
      </Page>
    );
  }

  const { view } = load;

  if (!view.configured) {
    return (
      <Page type="connection" mark={BITBUCKET_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="bitbucket"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.bitbucket.bitbucketCloudChecksCannotRunUntilAnAdministrator")}
        />
      </Page>
    );
  }

  const details = view.connection;
  const isConnected = details?.connected ?? false;
  const isDisconnected = details !== null && !details.connected;
  const scheduleOn = isConnected && (details?.scheduleEnabled ?? false);
  const intervalHours = details?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = view.latestRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const headerActions = canAdminister ? (
    <>
      {!isConnected ? (
        <Button
          label={isDisconnected ? t("providers.bitbucket.reconnectWorkspace") : t("providers.bitbucket.connectWorkspace")}
          variant="primary"
          isDisabled={connectMutation.isPending}
          onClick={openConnect}
        />
      ) : (
        <>
          {!scheduleOn && (
            <Button
              label={t("providers.common.enableSchedule")}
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
        label={t("providers.bitbucket.bitbucketCloudConnectionActions")}
        items={[
          ...(isConnected && scheduleOn
            ? [
              { label: t("providers.common.editSchedule"), isDisabled: scheduleMutation.isPending, onClick: openSchedule },
              { label: t("providers.common.disableSchedule"), isDisabled: scheduleMutation.isPending, onClick: disableSchedule },
              { type: "divider" as const },
            ]
            : []),
          ...(isConnected
            ? [{ label: t("providers.bitbucket.editConnection"), isDisabled: connectMutation.isPending, onClick: openConnect }]
            : []),
          ...credentials.items,
          ...(isConnected
            ? [
              { type: "divider" as const },
              {
                label: t("providers.common.disconnect"),
                variant: "destructive" as const,
                isDisabled: disconnectMutation.isPending,
                onClick: () => {
                  setDisconnectError("");
                  setConfirmingDisconnect(true);
                },
              },
            ]
            : []),
          ...removal.items(isDisconnected, true),
        ]}
      />
    </>
  ) : null;

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.bitbucket.workspace")}>
          {details ? <MachineText>{details.bbWorkspace}</MachineText> : t("providers.bitbucket.notConnected")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {scheduleOn && details?.intervalHours ? intervalText(details.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {view.latestRun ? <DateText value={view.latestRun.finishedAt} withTime /> : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {isConnected && details?.nextDueAt
            ? <DateText value={details.nextDueAt} withTime />
            : isDisconnected
              ? t("providers.common.stopped")
              : t("providers.common.notScheduled")}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {removal.dialog}
      {credentials.isOpen && <ConnectorConnect provider="bitbucket" access={access} onReplacementClose={credentials.close} />}
      <OverlayPresence value={connecting && canAdminister}>
        <ConnectWorkspaceDrawer
          existing={details}
          busy={connectMutation.isPending}
          error={connectError}
          onConnect={handleConnect}
          onClose={() => setConnecting(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={editingSchedule && canAdminister && isConnected}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={scheduleMutation.isPending}
          error={scheduleError}
          subtitle={t("providers.bitbucket.scheduledRunsCollectBitbucketCloudWorkspaceAndRepository")}
          onSave={handleSaveSchedule}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect && canAdminister && isConnected}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.bitbucket.disconnectBitbucketCloud")}
          description={t("providers.bitbucket.theStoredAPITokenIsWipedAndScheduled")}
          actionLabel={t("providers.common.disconnect")}
          actionVariant="destructive"
          isBusy={disconnectMutation.isPending}
          error={disconnectError || undefined}
          onConfirm={handleDisconnect}
        />
      </OverlayPresence>

      <OverlayPresence value={decidingRepo && canAdminister && isConnected ? decidingRepo : null}>
        {(activeRepo) => (
          <RepositoryDecisionDrawer
            key={activeRepo.repositoryUuid}
            repository={activeRepo}
            notCovered={view.notCovered.find((item) => item.repositoryUuid === activeRepo.repositoryUuid)}
            busy={repositoryDecisionMutation.isPending}
            error={decideError}
            onSave={(input) => handleDecideRepository(activeRepo, input)}
            onClose={() => setDecidingRepo(null)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={recordingRetro && canAdminister && isConnected && view.repositories.length > 0}>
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
      </OverlayPresence>

      <OverlayPresence value={recordingManual && canAdminister && isConnected && details ? details : null}>
        {(activeDetails) => (
          <ManualEvidenceDrawer
            key={manualRepoUuid ?? "manual-new"}
            bbWorkspace={activeDetails.bbWorkspace}
            repositories={view.repositories}
            initialRepositoryUuid={manualRepoUuid}
            busy={manualEvidenceMutation.isPending}
            error={manualError}
            onSave={handleRecordManual}
            onClose={() => setRecordingManual(false)}
          />
        )}
      </OverlayPresence>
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
          title={t("providers.bitbucket.workspace")}
          description={t("providers.bitbucket.connectABitbucketCloudWorkspaceToDiscoverRepositories")}
        >
          <EmptyState
            variant="first-use"
            placement="region"
            hint={
              canAdminister
                ? t("providers.bitbucket.chooseConnectWorkspaceAboveToVerifyTheServer")
                : t("providers.bitbucket.askAWorkspaceAdministratorToConnectABitbucket")
            }
          >
            {t("providers.bitbucket.noBitbucketCloudWorkspaceConnected")}
          </EmptyState>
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
        title={t("providers.common.access")}
        description={t("providers.bitbucket.theNarrowestBitbucketCloudAPIScopesTheConnector")}
      >
        {details?.accountEmail && (
          <Facts placement="page">
            <MetadataListItem label={t("providers.common.account")}>
              <MachineText>{details.accountEmail}</MachineText>
            </MetadataListItem>
          </Facts>
        )}
        <Rows aria-label={t("providers.bitbucket.bitbucketCloudAccess")}>
          {view.requiredScopes.map((scope) => {
            const accessMode = (
              <Text type="supporting" color="secondary">
                {scope.scope === "read:pullrequest:bitbucket"
                  ? t("providers.bitbucket.getOnlyScopePermitsPRComments")
                  : t("providers.common.readOnly")}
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
