import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { connectionHeaderLinks, useCredentialChange } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, EmptyState, Facts, Page, PageFailure, PageHeaderMenu, Region, Rows, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { renderOverlayError, shouldCloseRenderOverlay } from "./actionResult";
import { ConnectRenderDrawer } from "./ConnectRenderDrawer";
import { RenderTestsTable } from "./RenderTestsTable";
import {
  buildTestRows,
  PLAN_LABELS,
  RUN_FAILURES,
  type RenderNoticeFailure,
} from "./rules";
import type { RenderConnection as Connection, RenderConnectRequest } from "./transport";
import { useRenderConnection } from "./useRenderConnection";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";

const RENDER_MARK = { kind: "connector", id: "render" } as const;
const scheduleSubtitleText = () => connectorText("providers.render.scheduledRunsReadTheRenderWorkspaceAtThis");

/**
 * The single page notice (DESIGN.md pattern 18), most pressing first: failed refresh, disconnected
 * state, failed verification, a run that read nothing, missing read-only scopes, or an unreadable
 * server key file.
 */
function PageNotice({
  connection,
  verifyFailed,
  refreshFailure,
}: {
  connection: Connection;
  verifyFailed: RenderNoticeFailure | null;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.render.renderDataCouldNotBeRefreshed")}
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
        title={t("providers.render.renderIsDisconnected")}
        description={t("providers.render.scheduledRunsAreStoppedAndEarlierResultsStay9")}
      />
    );
  }
  if (verifyFailed) {
    return (
      <Banner
        status="error"
        role="alert"
        title={verifyFailed.title}
        description={verifyFailed.description}
      />
    );
  }
  if (connection.latestRun?.failure) {
    const failure = RUN_FAILURES[connection.latestRun.failure];
    return (
      <Banner
        status="error"
        role="alert"
        title={failure.title}
        description={failure.description}
      />
    );
  }
  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.render.renderDidNotGrant", { count: missingScopes.length, amount: connectorCount(missingScopes.length) })}
        description={t("providers.render.testsThatNeedRecordInsufficientEvidenceUntilThose", { v0: missingScopes.join(", ") })}
      />
    );
  }
  if (!connection.hasTokenFile) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.render.renderAPIKeyFileIsNotReady")}
        description={t("providers.render.confirmTheReadOnlyRenderAPIKeyFile")}
      />
    );
  }
  return null;
}

/** The Render workspace this workspace reads through a scoped read-only API key (never calling secret endpoints): its facts, 29 tests, and scopes. */
export default function RenderConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "render");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const [connectOpen, setConnectOpen] = useState(false);
  const [connectError, setConnectError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const {
    load,
    busy,
    verifyFailed,
    refreshFailure,
    refresh,
    connect,
    verify,
    runNow,
    saveSchedule,
    disconnect,
  } = useRenderConnection(access);
  const credentials = useCredentialChange(access, "render", load.kind === "ready" && Boolean(load.connection.connection && !load.connection.disconnected));

  const openConnect = useCallback(() => {
    toast.clearFailures();
    setConnectError("");
    setConnectOpen(true);
  }, [toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const openDisconnect = useCallback(() => {
    toast.clearFailures();
    setDisconnectError("");
    setConfirmingDisconnect(true);
  }, [toast]);

  const latestRun = load.kind === "ready" ? load.connection.latestRun : null;
  const testRows = buildTestRows(latestRun);

  if (load.kind === "loading") return <WorkspacePending view="render" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={RENDER_MARK} actions={null}>
        <PageFailure
          kind="refresh"
          announcement="status"
          headingLevel={2}
          title={t("providers.render.renderIsNotAvailableHere")}
          description={t("providers.render.theRenderConnectorIsUnavailableInThisWorkspace")}
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={RENDER_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.render.couldNotLoadTheRenderConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot")}
          onRetry={refresh}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={RENDER_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="render"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.render.renderSecurityTestsCannotRunUntilAnAdministrator")}
        />
      </Page>
    );
  }

  const details = connection.connection;
  const { running, disconnected, schedule } = connection;
  const isConnected = details !== null && !disconnected;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");

  async function submitConnect(request: RenderConnectRequest) {
    setConnectError("");
    const result = await connect(request, isConnected);
    if (shouldCloseRenderOverlay(result)) setConnectOpen(false);
    else setConnectError(renderOverlayError(result));
  }

  async function submitSchedule(hours: number, enabled: boolean, fromDialog: boolean) {
    setScheduleError("");
    const result = await saveSchedule({ intervalHours: hours, enabled }, fromDialog);
    if (shouldCloseRenderOverlay(result)) setEditingSchedule(false);
    else if (fromDialog) setScheduleError(renderOverlayError(result));
  }

  async function confirmDisconnect() {
    setDisconnectError("");
    const result = await disconnect();
    if (shouldCloseRenderOverlay(result)) setConfirmingDisconnect(false);
    else setDisconnectError(renderOverlayError(result));
  }

  const headerActions = !isConnected ? (
    <>
      <Button
        label={disconnected ? t("providers.render.reconnectRender") : t("providers.render.connectRender")}
        variant="primary"
        isDisabled={busy !== ""}
        onClick={openConnect}
      />
      <PageHeaderMenu label={t("providers.render.renderConnectionActions")} items={[...connectionHeaderLinks, ...removal.items(true, true)]} />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={busy !== "" || running}
          onClick={openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={busy === "run" || running}
        isDisabled={busy !== "" || running}
        onClick={runNow}
      />
      <PageHeaderMenu
        label={t("providers.render.renderConnectionActions")}
        items={[
          { label: t("providers.common.editConnection"), isDisabled: busy !== "" || running, onClick: openConnect },
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: busy !== "" || running, onClick: openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: busy !== "",
              onClick: () => void submitSchedule(intervalHours, false, false),
            },
          ] : []),
          { type: "divider" as const },
          ...credentials.items,
          { type: "divider" as const },
          {
            label: t("providers.common.disconnect"),
            variant: "destructive" as const,
            isDisabled: busy !== "",
            onClick: openDisconnect,
          },
          ...removal.items(disconnected),
        ]}
      />
    </>
  );

  const notice = (
    <PageNotice
      connection={connection}
      verifyFailed={verifyFailed}
      refreshFailure={refreshFailure}
    />
  );

  const facts = details ? (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.workspace")}>{details.targetName}</MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {scheduleOn ? intervalText(schedule!.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : latestRun
              ? <DateText value={latestRun.finishedAt} withTime />
              : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {disconnected
            ? t("providers.common.stopped")
            : connection.nextRunAt
              ? <DateText value={connection.nextRunAt} withTime />
              : t("providers.common.notScheduled")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.plan")}>{PLAN_LABELS[details.plan]}</MetadataListItem>
      </Facts>
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      {removal.dialog}
      {credentials.isOpen && <ConnectorConnect provider="render" access={access} onReplacementClose={credentials.close} />}
      <ConnectRenderDrawer
        isOpen={connectOpen}
        details={isConnected ? details : null}
        busy={busy === "connect"}
        error={connectError}
        onSave={(request) => void submitConnect(request)}
        onClose={() => { setConnectOpen(false); setConnectError(""); }}
      />

      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={busy === "schedule"}
          error={scheduleError}
          subtitle={scheduleSubtitleText()}
          onSave={(hours) => void submitSchedule(hours, true, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.common.disconnect2", { v0: details?.targetName ?? "Render" })}
          description={t("providers.render.theSealedRenderAPIKeyIsRemovedAnd")}
          actionLabel={t("providers.common.disconnect")}
          actionVariant="destructive"
          isBusy={busy === "disconnect"}
          error={disconnectError || undefined}
          onConfirm={() => void confirmDisconnect()}
        />
      </OverlayPresence>
    </>
  );

  const testsDescription = !isConnected && latestRun === null
    ? t("providers.render.connectARenderWorkspaceToRunAutomatedSecurity")
    : latestRun === null
      ? running
        ? t("providers.common.theFirstRunIsInProgressResultsAppear")
        : scheduleOn
          ? t("providers.render.noResultYetTheFirstScheduledRunRecords4")
          : t("providers.render.noResultYetRunNowOrEnableThe5")
      : running
        ? t("providers.render.aRunIsInProgressResultsUpdateHere")
        : t("providers.render.theLatestResultForEachRenderTestOpen");

  return (
    <Page
      type="connection"
      mark={RENDER_MARK}
      status={<ConnectorHealthText state={isConnected ? connection.health : "not_configured"} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <Region isDescriptionShown
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : t("providers.common.tests2", { v0: connectorCount(testRows.length) })}
        description={testsDescription}
      >
        {!isConnected && latestRun === null ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("providers.render.connectVerifiesTheServerSReadOnlyRender")}
          >
            {disconnected ? t("providers.render.reconnectRender") : t("providers.render.connectRender")}
          </EmptyState>
        ) : (
          <RenderTestsTable
            rows={testRows}
            finishedAt={latestRun?.finishedAt ?? null}
            running={running}
          />
        )}
      </Region>

      <Region
        title={t("providers.common.access")}
        description={isConnected
          ? t("providers.render.readOnlyPermissionsTheScopedAPIKeyNeeds")
          : t("providers.render.grantOnlyTheseSpecificReadRowsRatherThan")}
        actions={isConnected ? (
          <Button
            label={t("providers.common.verifyConnection")}
            variant="secondary"
            isLoading={busy === "verify"}
            isDisabled={busy !== "" || running}
            onClick={verify}
          />
        ) : undefined}
      >
        {(details || connection.secretReference) && (
          <Facts placement="page">
            {details && (
              <MetadataListItem label={t("providers.common.connectedBy")}>
                <Person person={details.connectedBy} />
              </MetadataListItem>
            )}
            {details && (
              <MetadataListItem label={t("providers.common.connected")}>
                <DateText value={details.connectedAt} withTime />
              </MetadataListItem>
            )}
            {connection.secretReference && (
              <MetadataListItem label={t("providers.render.keyFile")}>
                <Identifier value={connection.secretReference} label={t("providers.render.apiKeyFilePath")} isWhole />
              </MetadataListItem>
            )}
            {details?.orgId && (
              <MetadataListItem label={t("providers.common.organization")}>
                <Identifier value={details.orgId} label={t("providers.render.renderOrganizationID")} />
              </MetadataListItem>
            )}
          </Facts>
        )}
        {connection.scopes.length > 0 && (
          <Rows aria-label={t("providers.render.renderAccess")}>
            {connection.scopes.map((scope) => {
              const status = (
                <LifecycleText
                  kind="connector_scope"
                  state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"}
                />
              );
              return (
                <ListItem
                  key={scope.scope}
                  align="first-line"
                  label={<Text weight="semibold">{scope.scope}</Text>}
                  description={(
                    <TightStack>
                      <Text color="secondary">{scope.purpose}</Text>
                      {narrow && status}
                    </TightStack>
                  )}
                  endContent={narrow ? undefined : status}
                />
              );
            })}
          </Rows>
        )}
      </Region>
    </Page>
  );
}
