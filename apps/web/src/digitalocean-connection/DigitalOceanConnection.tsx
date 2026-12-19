import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useId, useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { connectionHeaderLinks, useCredentialChange } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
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
  type FactItem,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  buildTestRows,
  countMissingPermissionTests,
  PLAN_LABELS,
  RUN_FAILURES,
  type FailureNotice,
} from "./catalog";
import ConnectDialog from "./ConnectDialog";
import DigitalOceanTestsTable from "./DigitalOceanTestsTable";
import type { DigitaloceanConnection, DigitaloceanTargetMismatch } from "./transport";
import { useDigitalOceanConnection } from "./useDigitalOceanConnection";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";

const DIGITALOCEAN_MARK = { kind: "connector", id: "digitalocean" } as const;
const scheduleSubtitleText = () => connectorText("providers.digitalocean.scheduledRunsReadTheConnectedDigitalOceanTeamAt");

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: DigitaloceanConnection };

/**
 * The one notice the page shows, most pressing first: refresh failure, disconnected state,
 * token target mismatch, verify failure, top-level run failure, or missing read scopes.
 */
function PageNotice({
  connection,
  refreshFailure,
  targetMismatch,
  verifyFailed,
  missingPermissionCount,
  onReconnect,
}: {
  connection: DigitaloceanConnection;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
  targetMismatch: DigitaloceanTargetMismatch | null;
  verifyFailed: FailureNotice | null;
  missingPermissionCount: number;
  onReconnect: () => void;
}): ReactNode {
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.digitalocean.digitaloceanDataCouldNotBeRefreshed")}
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
        title={t("providers.digitalocean.digitaloceanIsDisconnected")}
        description={t("providers.digitalocean.scheduledRunsAreStoppedAndEarlierResultsStay3")}
      />
    );
  }
  const mismatch = targetMismatch ?? connection.latestRun?.receipt.inputs.targetMismatch ?? null;
  if (mismatch) {
    return (
      <Banner
        status="error"
        role="alert"
        title={t("providers.digitalocean.theTokenNowResolvesToADifferentDigitalOcean")}
        description={t("providers.digitalocean.collectionStoppedSoEvidenceFromAnotherTeamIs")}
        endContent={<Button label={t("providers.common.reconnect")} variant="secondary" onClick={onReconnect} />}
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
  const failure = connection.latestRun?.failure ? RUN_FAILURES[connection.latestRun.failure] : null;
  if (failure) {
    return (
      <Banner
        status="error"
        role="alert"
        title={failure.title}
        description={failure.description}
      />
    );
  }
  if (missingPermissionCount > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.digitalocean.missingScopes", { count: missingPermissionCount, amount: connectorCount(missingPermissionCount) })}
        description={t("providers.digitalocean.testsThatNeedMissingCustomReadOnlyScopes")}
      />
    );
  }
  return undefined;
}

/** The DigitalOcean team connected to this workspace, its 32 posture tests, schedule, and read-only access. */
export default function DigitalOceanConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "digitalocean");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const state = useDigitalOceanConnection(access);
  const { query, refresh } = state;
  const current = query.data;
  const credentials = useCredentialChange(access, "digitalocean", Boolean(current?.connection && !current.disconnected));

  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? (query.error instanceof ApiError && query.error.status === 404
        ? { kind: "unavailable" }
        : { kind: "error" })
      : { kind: "loading" };

  const latestRun = load.kind === "ready" ? load.connection.latestRun : null;
  const testRows = useMemo(() => buildTestRows(latestRun), [latestRun]);

  if (load.kind === "loading") return <WorkspacePending view="digitalocean" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={DIGITALOCEAN_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="digitalocean"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.digitalocean.digitaloceanPostureTestsAreUnavailableInThisWorkspace")}
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={DIGITALOCEAN_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.digitalocean.couldNotLoadTheDigitalOceanConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot2")}
          onRetry={refresh}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={DIGITALOCEAN_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="digitalocean"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.digitalocean.digitaloceanPostureTestsCannotRunUntilAnAdministrator")}
        />
      </Page>
    );
  }

  const details = connection.connection;
  const isConnected = details !== null && !connection.disconnected;
  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? t("providers.common.runAgain") : t("providers.common.runNow");
  const busy = state.connecting || state.verifying || state.runningNow || state.savingSchedule || state.disconnecting;

  const headerActions = !isConnected ? (
    <>
      <Button
        label={disconnected ? t("providers.digitalocean.reconnectDigitalOcean") : t("providers.digitalocean.connectDigitalOcean")}
        variant="primary"
        isLoading={state.connecting}
        isDisabled={busy}
        onClick={() => state.openConnect(disconnected ? "reconnect" : "connect")}
      />
      <PageHeaderMenu label={t("providers.digitalocean.digitaloceanConnectionActions")} items={[...connectionHeaderLinks, ...removal.items(true, true)]} />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={state.savingSchedule || disconnected}
          onClick={state.openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={state.runningNow || running}
        isDisabled={state.runningNow || running || disconnected}
        onClick={state.runNow}
      />
      <PageHeaderMenu
        label={t("providers.digitalocean.digitaloceanConnectionActions")}
        items={[
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: state.savingSchedule || disconnected, onClick: state.openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: state.savingSchedule,
              onClick: () => state.changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          {
            label: t("providers.digitalocean.changePlan"),
            isDisabled: busy,
            onClick: () => state.openConnect("plan"),
          },
          { type: "divider" as const },
          ...credentials.items,
          { type: "divider" as const },
          {
            label: t("providers.common.disconnect"),
            variant: "destructive" as const,
            isDisabled: state.disconnecting,
            onClick: state.openDisconnect,
          },
          ...removal.items(disconnected),
        ]}
      />
    </>
  );

  const missingPermissionCount = countMissingPermissionTests(latestRun);
  const notice = (
    <PageNotice
      connection={connection}
      refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null}
      targetMismatch={state.targetMismatch}
      verifyFailed={state.verifyFailed}
      missingPermissionCount={missingPermissionCount}
      onReconnect={() => state.openConnect("reconnect")}
    />
  );

  const connectionFacts: FactItem[] = details
    ? [
      {
        label: t("providers.digitalocean.team"),
        value: details.targetName || <MachineText>{details.targetId}</MachineText>,
      },
      {
        label: t("providers.common.schedule"),
        value: scheduleOn ? intervalText(intervalHours) : t("providers.common.off"),
      },
      {
        label: t("providers.common.latestRun"),
        value: running ? (
          <LifecycleText kind="connector_run" state="running" />
        ) : latestRun ? (
          <DateText value={latestRun.finishedAt} withTime />
        ) : (
          t("providers.common.noRunYet")
        ),
      },
      {
        label: t("providers.common.nextRun"),
        value: connection.nextRunAt ? (
          <DateText value={connection.nextRunAt} withTime />
        ) : disconnected ? (
          t("providers.common.stopped")
        ) : (
          t("providers.common.notScheduled")
        ),
      },
      {
        label: t("providers.digitalocean.plan"),
        value: PLAN_LABELS[details.plan],
      },
    ]
    : [];

  const facts = connectionFacts.length > 0 ? (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page" items={connectionFacts} />
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      {removal.dialog}
      {credentials.isOpen && <ConnectorConnect provider="digitalocean" access={access} onReplacementClose={credentials.close} />}
      <OverlayPresence value={state.connectMode}>
        {(activeMode) => (
          <ConnectDialog
            mode={activeMode}
            initialPlan={details?.plan ?? "standard"}
            secretReference={connection.secretReference}
            busy={state.connecting}
            error={state.connectError}
            onSave={state.submitConnect}
            onClose={state.closeConnect}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={state.editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={state.savingSchedule}
          error={state.scheduleError}
          subtitle={scheduleSubtitleText()}
          onSave={(hours) => state.changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={state.closeSchedule}
        />
      </OverlayPresence>

      <OverlayPresence value={state.confirmingDisconnect}>
        <ConfirmDialog
          onClose={state.closeDisconnect}
          title={details?.targetName ? t("providers.digitalocean.disconnect2", { v0: details.targetName }) : t("providers.digitalocean.disconnectDigitalOcean")}
          description={t("providers.digitalocean.theSealedPersonalAccessTokenIsDeletedAnd")}
          actionLabel={t("providers.common.disconnect")}
          actionVariant="destructive"
          isBusy={state.disconnecting}
          error={state.disconnectError || undefined}
          onConfirm={state.confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  const accessFacts: FactItem[] = [
    ...(connection.secretReference
      ? [{
        label: t("providers.digitalocean.tokenFile"),
        value: <Identifier value={connection.secretReference} label={t("providers.digitalocean.tokenFilePath")} isWhole />,
      }]
      : []),
    ...(details
      ? [
        { label: t("providers.common.connectedBy"), value: <Person person={details.connectedBy} /> },
        { label: t("providers.digitalocean.connected"), value: <DateText value={details.connectedAt} withTime /> },
      ]
      : []),
  ];

  const testsDescription = !isConnected && latestRun === null
    ? t("providers.digitalocean.connectDigitalOceanToRunAll32AutomatedSecurity")
    : latestRun === null
      ? running
        ? t("providers.common.theFirstRunIsInProgressResultsAppear")
        : scheduleOn
          ? t("providers.digitalocean.noResultsYetTheFirstScheduledRunRecords")
          : t("providers.digitalocean.noResultsYetRunNowOrEnableThe")
      : t("providers.digitalocean.latestResultsForTheConnectedTeamOpenA");

  return (
    <Page
      type="connection"
      mark={DIGITALOCEAN_MARK}
      status={<ConnectorHealthText state={isConnected ? connection.health : "not_configured"} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <Region isDescriptionShown
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : t("providers.common.tests22", { v0: testRows.length })}
        description={testsDescription}
      >
        {!isConnected && latestRun === null ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("providers.digitalocean.connectVerifiesTheServerSCustomScopedRead")}
          >
            {disconnected ? t("providers.digitalocean.reconnectDigitalOcean") : t("providers.digitalocean.connectDigitalOcean")}
          </EmptyState>
        ) : (
          <DigitalOceanTestsTable
            rows={testRows}
            finishedAt={latestRun?.finishedAt ?? null}
            running={running}
          />
        )}
      </Region>

      <Region
        title={t("providers.common.access")}
        description={t("providers.digitalocean.openComplianceReadsDigitalOceanThroughACustomScoped")}
        actions={isConnected ? (
          <Button
            label={t("providers.common.verifyConnection")}
            variant="secondary"
            isLoading={state.verifying}
            isDisabled={state.verifying || state.runningNow || running}
            onClick={state.verify}
          />
        ) : undefined}
      >
        {accessFacts.length > 0 && <Facts placement="page" items={accessFacts} />}
        {connection.scopes.length > 0 && (
          <Rows aria-label={t("providers.digitalocean.digitaloceanScopes")}>
            {connection.scopes.map((scope) => (
              <ListItem
                key={scope.scope}
                label={<MachineText><BreakAtSeparators value={scope.scope} /></MachineText>}
                description={<Text color="secondary">{scope.purpose}</Text>}
              />
            ))}
          </Rows>
        )}
      </Region>
    </Page>
  );
}
