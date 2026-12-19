import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useId } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { connectionHeaderLinks, useCredentialChange } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, Facts, MachineText, Page, PageFailure, PageHeaderMenu, Region, Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import {
  HerokuConnectDialog,
  HerokuParametersDrawer,
  type HerokuConnectDialogMode,
} from "./HerokuOverlays";
import { HerokuTestsTable } from "./HerokuTestsTable";
import {
  configuredParameterRows,
  HEROKU_TESTS,
  isSelectablePlan,
  PLAN_LABELS,
  RUN_FAILURE_MESSAGES,
  type NoticeMessage,
} from "./rules";
import type { HerokuConnection as Connection } from "./transport";
import { useHerokuConnection } from "./useHerokuConnection";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";

const HEROKU_MARK = { kind: "connector", id: "heroku" } as const;
const scheduleSubtitleText = () => connectorText("providers.heroku.scheduledRunsReadTheHerokuAccountAtThis");

/**
 * The one notice the page shows (DESIGN.md pattern 18), most pressing first:
 * a refresh failure that left prior results on screen, a disconnected connection,
 * a failed verification, a failed run, then an incomplete run.
 */
function PageNotice({
  connection,
  refreshFailure,
  verifyFailed,
}: {
  connection: Connection;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
  verifyFailed: NoticeMessage | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.heroku.herokuDataCouldNotBeRefreshed")}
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
        title={t("providers.heroku.herokuIsDisconnected")}
        description={(
          <>
            {t("providers.heroku.scheduledRunsAreStoppedAndEarlierResultsStay")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.heroku.toRunTestsAgain")}
          </>
        )}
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
  const runFailure = connection.latestRun?.failure ? RUN_FAILURE_MESSAGES[connection.latestRun.failure] : null;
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
  if (connection.latestRun && !connection.latestRun.complete) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.heroku.notEveryHerokuCheckCouldBeReadIn")}
        description={t("providers.heroku.checksThatHitASourceLimitOrLacked")}
      />
    );
  }
  return null;
}

/** The Heroku account this workspace reads through a read-only OAuth token file, its tests, parameters and access. */
export default function HerokuConnection({ access }: { access: WorkspaceAccess }) {
  const removal = useConnectionRemoval(access, "heroku");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const vm = useHerokuConnection(access);
  const current = vm.load.kind === "ready" ? vm.load.connection : undefined;
  const credentials = useCredentialChange(access, "heroku", Boolean(current?.connection && !current.disconnected));

  if (vm.load.kind === "loading") return <WorkspacePending view="heroku" />;
  if (vm.load.kind === "error") {
    const unavailable = vm.load.error instanceof ApiError && vm.load.error.status === 404;
    return (
      <Page type="connection" mark={HEROKU_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={unavailable ? t("providers.heroku.herokuIsNotAvailable") : t("providers.heroku.couldNotLoadTheHerokuConnection")}
          description={unavailable
            ? t("providers.heroku.theHerokuConnectorIsOnlyAvailableInA")
            : t("providers.common.theConnectionAndTheLatestResultsCouldNot")}
          onRetry={vm.refresh}
        />
      </Page>
    );
  }

  const { connection } = vm.load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={HEROKU_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="heroku"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.heroku.herokuComplianceTestsCannotRunUntilAnAdministrator")}
        />
      </Page>
    );
  }

  const connected = connection.connection;
  const { running, disconnected, schedule, latestRun } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");
  const busy = vm.busy;

  const headerActions = !connected ? (
    <>
      <Button
        label={disconnected ? t("providers.heroku.reconnectHeroku") : t("providers.heroku.connectHeroku")}
        variant="primary"
        isLoading={busy === "connect"}
        isDisabled={busy !== ""}
        onClick={vm.openConnect}
      />
      <PageHeaderMenu label={t("providers.heroku.herokuConnectionActions")} items={[...connectionHeaderLinks, ...removal.items(true, true)]} />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={busy !== "" || disconnected}
          onClick={vm.openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={busy === "run" || running}
        isDisabled={busy !== "" || running || disconnected}
        onClick={vm.runNow}
      />
      <PageHeaderMenu
        label={t("providers.heroku.herokuConnectionActions")}
        items={[
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: busy !== "" || disconnected, onClick: vm.openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: busy !== "",
              onClick: () => vm.saveSchedule(intervalHours, false, false),
            },
            { type: "divider" as const },
          ] : []),
          ...(!disconnected ? [
            { label: t("providers.heroku.changePlan"), isDisabled: busy !== "" || running, onClick: vm.openConnect },
            { type: "divider" as const },
          ] : []),
          ...credentials.items,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: t("providers.common.reconnect"), isDisabled: busy !== "", onClick: vm.openConnect }]
            : [{
              label: t("providers.common.disconnect"),
              variant: "destructive" as const,
              isDisabled: busy !== "",
              onClick: vm.openDisconnect,
            }]),
          ...removal.items(disconnected),
        ]}
      />
    </>
  );

  const facts = connected ? (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.account")}>{connected.targetName}</MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : latestRun
              ? <DateText value={latestRun.finishedAt} withTime />
              : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected
              ? t("providers.common.stopped")
              : t("providers.common.notScheduled")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.plan")}>{PLAN_LABELS[connected.plan]}</MetadataListItem>
      </Facts>
    </ContentStack>
  ) : undefined;

  const paramRows = connected ? configuredParameterRows(connected.parameters) : [];
  const testCount = latestRun ? Math.max(HEROKU_TESTS.length, latestRun.checks.length) : HEROKU_TESTS.length;
  const connectMode: HerokuConnectDialogMode = disconnected ? "reconnect" : connected ? "plan" : "connect";

  const overlays = (
    <>
      {removal.dialog}
      {credentials.isOpen && <ConnectorConnect provider="heroku" access={access} onReplacementClose={credentials.close} />}
      <OverlayPresence value={vm.connectOpen ? connectMode : null}>
        {(activeMode) => (
          <HerokuConnectDialog
            mode={activeMode}
            initialPlan={connected && isSelectablePlan(connected.plan) ? connected.plan : null}
            busy={busy === "connect"}
            error={vm.connectError}
            onConnect={(request) => vm.submitConnect(
              connected ? { ...request, parameters: connected.parameters } : request,
              activeMode,
            )}
            onClose={vm.closeConnect}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={vm.scheduleOpen}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={busy === "schedule"}
          error={vm.scheduleError}
          subtitle={scheduleSubtitleText()}
          onSave={(hours) => vm.saveSchedule(hours, true, true)}
          onClose={vm.closeSchedule}
        />
      </OverlayPresence>

      <OverlayPresence value={vm.parametersOpen && connected ? connected : null}>
        {(activeConnected) => (
          <HerokuParametersDrawer
            isOpen
            parameters={activeConnected.parameters}
            busy={busy === "parameters"}
            error={vm.parametersError}
            onSave={(next) => vm.saveParameters(intervalHours, scheduleOn, next)}
            onClose={vm.closeParameters}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={vm.disconnectOpen && connected ? connected : null}>
        {(activeConnected) => (
          <ConfirmDialog
            onClose={vm.closeDisconnect}
            title={t("providers.common.disconnect2", { v0: activeConnected.targetName })}
            description={t("providers.heroku.theSealedHerokuTokenIsDeletedAndScheduled")}
            actionLabel={t("providers.common.disconnect")}
            actionVariant="destructive"
            isBusy={busy === "disconnect"}
            error={vm.disconnectError || undefined}
            onConfirm={vm.confirmDisconnect}
          />
        )}
      </OverlayPresence>
    </>
  );

  const accessRegion = (
    <Region
      title={t("providers.common.access")}
      description={t("providers.heroku.openComplianceReadsHerokuThroughAServerSide")}
      actions={connected && !disconnected ? (
        <Button
          label={t("providers.common.verifyConnection")}
          variant="secondary"
          isLoading={busy === "verify"}
          isDisabled={busy !== "" || running}
          onClick={vm.verify}
        />
      ) : undefined}
    >
      {connected && (
        <Facts placement="page">
          <MetadataListItem label={t("providers.common.connectedBy")}>
            <Person person={connected.connectedBy} />
          </MetadataListItem>
          <MetadataListItem label={t("providers.heroku.connectedOn")}>
            <DateText value={connected.connectedAt} withTime />
          </MetadataListItem>
          <MetadataListItem label={t("providers.heroku.tokenSource")}>{t("providers.heroku.serverTokenFile")}</MetadataListItem>
        </Facts>
      )}
      {connection.scopes.length > 0 && (
        <Rows aria-label={t("providers.heroku.herokuAccess")}>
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
  );

  return (
    <Page
      type="connection"
      mark={HEROKU_MARK}
      status={<ConnectorHealthText state={connected && !disconnected ? connection.health : "not_configured"} />}
      actions={headerActions}
      notice={(
        <PageNotice
          connection={connection}
          refreshFailure={vm.refreshFailure}
          verifyFailed={vm.verifyFailed}
        />
      )}
      facts={facts}
      overlays={overlays}
    >
      {connected ? (
        <>
          <Region
            isDescriptionShown
            title={t("providers.common.tests")}
            meta={running ? <LifecycleText kind="connector_run" state="running" /> : t("providers.common.tests2", { v0: connectorCount(testCount) })}
            description={latestRun === null
              ? running
                ? t("providers.common.theFirstRunIsInProgressResultsAppear")
                : scheduleOn
                  ? t("providers.heroku.noResultYetRunNowOrWaitFor")
                  : t("providers.heroku.noResultYetRunNowOrEnableThe")
              : t("providers.heroku.latestResultsForThisHerokuAccountOpenA")}
          >
            <HerokuTestsTable
              results={latestRun?.checks ?? []}
              finishedAt={latestRun?.finishedAt ?? null}
              running={running}
            />
          </Region>

          <Region
            title={t("providers.heroku.ruleParameters")}
            description={t("providers.heroku.optionalOrganisationThresholdsAndAllowlistsCopiedIntoEvery")}
            actions={(
              <Button
                label={t("providers.heroku.editParameters")}
                variant="secondary"
                isDisabled={busy !== "" || disconnected}
                onClick={vm.openParameters}
              />
            )}
          >
            {paramRows.length > 0 ? (
              <Rows aria-label={t("providers.heroku.herokuRuleParameters")}>
                {paramRows.map((row) => (
                  <ListItem
                    key={row.key}
                    label={row.label}
                    description={row.value}
                  />
                ))}
              </Rows>
            ) : (
              <Text color="secondary">{t("providers.heroku.noRuleParametersSetYetChooseEditParameters")}</Text>
            )}
          </Region>

          {accessRegion}
        </>
      ) : (
        <>
          {latestRun ? (
            <Region
              isDescriptionShown
              title={t("providers.common.tests")}
              meta={t("providers.common.tests2", { v0: connectorCount(testCount) })}
              description={t("providers.heroku.earlierResultsRecordedBeforeHerokuWasDisconnectedReconnect")}
            >
              <HerokuTestsTable
                results={latestRun.checks}
                finishedAt={latestRun.finishedAt}
                running={false}
              />
            </Region>
          ) : (
            <Region
              isDescriptionShown
              title={t("providers.common.tests")}
              meta={t("providers.common.tests2", { v0: connectorCount(testCount) })}
              description={t("providers.heroku.connectHerokuToVerifyTheServerTokenFile")}
            >
              <EmptyState
                variant="first-use"
                placement="region"
                hint={t("providers.heroku.connectVerifiesTheReadOnlyOAuthTokenFile")}
              >
                {disconnected ? t("providers.heroku.reconnectHeroku") : t("providers.heroku.connectHeroku")}
              </EmptyState>
            </Region>
          )}
          {accessRegion}
        </>
      )}
    </Page>
  );
}
