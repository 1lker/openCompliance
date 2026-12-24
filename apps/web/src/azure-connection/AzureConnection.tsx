import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import { ConnectorFindingScope } from "../connectors/rowFindings";
import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import {
  Actions,
  ContentStack,
  Facts,
  MachineText,
  PageFailure,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { WorkspacePending } from "../WorkspaceFeedback";
import type {
  AzureConnection as Connection,
  AzureCredentialSource,
  AzureSubscriptionAccess,
  AzureSubscriptionResults,
  AzureTestResult,
  AzureVerification,
} from "./transport";
import { useAzureConnection, type AzureVerificationState } from "./useAzureConnection";
import FindSubscriptionsDrawer from "./FindSubscriptionsDrawer";
import { ConnectorTestList } from "../connectors/ConnectorResults";
import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { summarizeTargets } from "../connectors/targetResults";
import { testTitle } from "../i18n/testTitles";

const credentialLabels: Record<AzureCredentialSource, string> = {
  get client_secret() { return connectorText("providers.common.clientSecretFile"); },
  get client_certificate() { return connectorText("providers.common.clientCertificateFile"); },
  get azure_cli() { return connectorText("providers.azure.azureCLILogin"); },
};

const coverageKinds: Record<AzureTestResult["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

const credentialStates: Record<AzureVerification["credential"], { state: ConnectionHealthState; reason?: string }> = {
  accepted: { state: "verified", get reason() { return connectorText("providers.azure.credentialAccepted"); } },
  unreadable: { state: "failing", get reason() { return connectorText("providers.azure.theCredentialCannotBeReadOnTheServer"); } },
  refused: { state: "failing", get reason() { return connectorText("providers.azure.azureRefusedTheCredential"); } },
  unavailable: { state: "degraded", get reason() { return connectorText("providers.azure.azureSignInCouldNotBeReached"); } },
};

const accessStates: Record<AzureSubscriptionAccess, { state: ConnectionHealthState; reason: string }> = {
  readable: { state: "verified", get reason() { return connectorText("providers.azure.readable"); } },
  unreadable: { state: "failing", get reason() { return connectorText("providers.azure.notReadableByThisIdentity"); } },
  other_tenant: { state: "failing", get reason() { return connectorText("providers.azure.inAnotherTenantSoItIsNotRead"); } },
  not_enabled: { state: "degraded", get reason() { return connectorText("providers.azure.notEnabledSoItsResourcesAreNotRead"); } },
};

function LatestRun({ connection }: { connection: Connection }) {
  const { t } = useTranslation("evidence-connectors");
  const run = connection.lastRun;
  if (!run) return <Text>{t("providers.common.noRunYet")}</Text>;
  if (run.running) return <Text>{t("providers.common.runningSince")} <DateText value={run.startedAt} withTime /></Text>;
  if (!run.finishedAt) {
    return (
      <TightStack>
        <Text>{t("providers.common.started")} <DateText value={run.startedAt} withTime /></Text>
        <CoverageText coverage="not_assessed" detail={t("providers.common.theRunStoppedBeforeItFinishedRunIt")} />
      </TightStack>
    );
  }
  return (
    <TightStack>
      <Text><DateText value={run.finishedAt} withTime /></Text>
      <CoverageText coverage={run.complete ? "covered" : "partial"}
        detail={run.complete ? undefined : t("providers.azure.notEverySubscriptionOrTestCouldBeRead")} />
    </TightStack>
  );
}

function AzureFacts({ connection }: { connection: Connection }) {
  const { t } = useTranslation("evidence-connectors");
  const { schedule } = connection;
  const count = connection.subscriptions.length;
  return (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.azure.subscriptions")}>
          {count === 1 && connection.results[0]?.subscriptionName || t("providers.azure.subscriptions2Count", { count, amount: connectorCount(count) })}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}><LatestRun connection={connection} /></MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : connection.disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
        </MetadataListItem>
        {connection.tenantId && (
          <MetadataListItem label={t("providers.common.tenant")}>
            <Identifier value={connection.tenantId} label={t("providers.common.tenantID")} />
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );
}

function VerificationResult({ result }: { result: AzureVerification }) {
  const { t } = useTranslation("evidence-connectors");
  const credential = credentialStates[result.credential];
  return (
    <ContentStack>
      <TightStack>
        <Text type="supporting" color="secondary">
          {t("providers.common.verified")} <DateText value={result.checkedAt} withTime /> {t("providers.azure.withCredential")} {credentialLabels[result.credentialSource].toLowerCase()}
        </Text>
        <ConnectorHealthText state={credential.state} reason={credential.reason} />
      </TightStack>
      {result.subscriptions.length > 0 && (
        <Rows aria-label={t("providers.azure.subscriptionsVerified")}>
          {result.subscriptions.map((subscription) => {
            const access = accessStates[subscription.access];
            const missing = subscription.missingPermissions;
            return (
              <ListItem
                key={subscription.subscriptionId}
                label={<bdi>{subscription.subscriptionName}</bdi>}
                description={
                  <TightStack>
                    <ConnectorHealthText
                      state={missing.length > 0 ? "degraded" : access.state}
                      reason={missing.length > 0 ? t("providers.azure.missing", { v0: missing.join(", ") }) : access.reason}
                    />
                    {subscription.access === "readable" && !subscription.permissionsRead && (
                      <Text color="secondary">{t("providers.azure.itsPermissionsCouldNotBeReadSoThey")}</Text>
                    )}
                  </TightStack>
                }
              />
            );
          })}
        </Rows>
      )}
    </ContentStack>
  );
}

function VerificationPanel({ verification }: { verification: AzureVerificationState }) {
  const { t } = useTranslation("evidence-connectors");
  if (verification.kind === "error") {
    return (
      <Banner
        status="warning"
        role="alert"
        title={t("providers.azure.theAzureConnectionCouldNotBeVerified")}
        description={t("providers.azure.azureCouldNotBeReachedTryAgain")}
      />
    );
  }
  if (verification.kind !== "ready") return null;
  return <VerificationResult result={verification.result} />;
}

/** One subscription's own results; one that no longer counts keeps its day and its check. */
function subscriptionRows(subscription: AzureSubscriptionResults): ConnectorTestRow[] {
  return subscription.tests.map(({ lapsed, ...test }) => (lapsed
    ? { ...test, result: "not_run", isLapsed: true, coverage: null, coverageReasons: [] }
    : { ...test, coverage: coverageKinds[test.coverage] }));
}

/** Every configured subscription; one that was never read has its ID for a name and no tests. */
function configuredSubscriptions(connection: Connection): AzureSubscriptionResults[] {
  const read = new Set(connection.results.map((subscription) => subscription.subscriptionId));
  return [
    ...connection.results,
    ...connection.subscriptions.filter((id) => !read.has(id)).map((id) => ({ subscriptionId: id, subscriptionName: id, tests: [] })),
  ];
}

/** One subscription's own results; with several, each test's worst one. */
function azureTestRows(connection: Connection): ConnectorTestRow[] {
  const subscriptions = configuredSubscriptions(connection);
  const [only, ...others] = connection.results.length > 0 ? subscriptions : [];
  if (only && others.length === 0) return subscriptionRows(only);
  return connection.tests.map((test) => summarizeTargets(
    test,
    connection.results.flatMap((subscription) => subscription.tests.filter((item) => item.ruleId === test.ruleId)),
    subscriptions.length,
  ));
}

function SubscriptionResults({ subscription }: { subscription: AzureSubscriptionResults }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Region
      level={3}
      title={subscription.subscriptionName}
      meta={subscription.subscriptionName !== subscription.subscriptionId
        && <MachineText type="supporting" color="secondary">{subscription.subscriptionId}</MachineText>}
    >
      {subscription.tests.length > 0
        ? <ConnectorTestList label={t("providers.azure.testsIn", { v0: subscription.subscriptionName })} rows={subscriptionRows(subscription).map((row) => ({ ...row, targetId: subscription.subscriptionId }))} />
        : <Text as="p" color="secondary">{t("providers.common.notRunYet")}</Text>}
    </Region>
  );
}

function NotConfigured({ connection, access }: {
  connection: Connection;
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  return (
    <ConnectorScreen
      provider="azure"
      setup={{ access, consequence: t("providers.azure.theAzureSecurityTestsDoNotRunUntil") }}
    >
      {/* The example workspace shows Azure as connected, with a result for each of these tests. */}
      {settled && !isExampleWorkspace && <ConnectorTestsRegion title={t("providers.azure.testsThatRunOnceAzureIsConnected")} meta={t("providers.common.tests22", { v0: connection.tests.length })}>
        <Rows aria-label={t("providers.azure.azureTests")}>
          {connection.tests.map((test) => <ListItem key={test.ruleId} label={<Text>{testTitle(test.title)}</Text>} />)}
        </Rows>
      </ConnectorTestsRegion>}
    </ConnectorScreen>
  );
}

export default function AzureConnection({ access }: {
  access: WorkspaceAccess;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const removal = useConnectionRemoval(access, "azure");
  const { t } = useTranslation("evidence-connectors");
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  const {
    viewState, verification, starting, savingSchedule, togglingConnection,
    retry, verify, runNow, saveSchedule, setConnectionState, showAdded,
  } = useAzureConnection(access);
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [findingSubscriptions, setFindingSubscriptions] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const toast = useActionToast();

  const credentials = useCredentialChange(access, "azure", viewState.kind === "ready" && viewState.connection.configured && !viewState.connection.disconnected);
  if (viewState.kind === "loading") return <WorkspacePending view="azure" />;

  if (viewState.kind === "unavailable") {
    return (
      <ConnectorScreen provider="azure" denied />
    );
  }

  if (viewState.kind === "error") {
    return (
      <ConnectorScreen provider="azure" actions={null}>
        <PageFailure
          kind="load"
          title={t("providers.azure.couldNotLoadTheAzureConnection")}
          description={t("providers.common.tryAgain")}
          onRetry={retry}
        />
      </ConnectorScreen>
    );
  }

  const { connection } = viewState;
  if (!connection.configured) return <NotConfigured connection={connection} access={access} />;

  const subscriptions = configuredSubscriptions(connection);
  const running = connection.lastRun?.running ?? false;
  const scheduleOn = connection.schedule?.enabled ?? false;
  const intervalHours = connection.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;

  // The example workspace has no real connection to ask.
  const canFind = settled && !isExampleWorkspace && !connection.disconnected;

  function openSchedule() {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }

  async function submitSchedule(enabled: boolean, hours: number) {
    setScheduleError("");
    const error = await saveSchedule({ enabled, intervalHours: hours });
    // "" means the save was refused: the dialog closes, unless it holds the refusal with what was typed.
    if (error === "") stopUnlessDeferred(() => setEditingSchedule(false));
    else if (!error) setEditingSchedule(false);
    else if (editingSchedule) setScheduleError(error);
    else toast.failed(error);
  }

  async function confirmDisconnect() {
    setDisconnectError("");
    const error = await setConnectionState(false);
    if (error) setDisconnectError(error);
    else setConfirmingDisconnect(false);
  }

  async function reconnect() {
    const error = await setConnectionState(true);
    if (error) toast.failed(error);
  }

  const headerActions: ConnectorActions = {
    label: t("providers.azure.azureConnectionActions"),
    primary: {
      label: connection.lastRun ? t("providers.common.runAgain") : t("providers.common.runNow"),
      loading: starting || running,
      disabled: connection.disconnected || running || starting,
      start: () => void runNow(),
    },
    schedule: {
      enabled: scheduleOn,
      editDisabled: savingSchedule || connection.disconnected,
      disableDisabled: savingSchedule,
      edit: openSchedule,
      disable: () => void submitSchedule(false, intervalHours),
    },
    items: [
      ...(canFind ? [{ label: t("providers.azure.find.title"), onClick: () => setFindingSubscriptions(true) }] : []),
      ...credentials.items,
    ],
    lifecycle: {
      disconnected: connection.disconnected,
      busy: togglingConnection,
      reconnect,
      confirmDisconnect: () => {
        setDisconnectError("");
        setConfirmingDisconnect(true);
      },
      removal: removal.items(connection.disconnected),
    },
  };

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider="azure" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={findingSubscriptions}>
        <FindSubscriptionsDrawer access={access} onClose={() => setFindingSubscriptions(false)}
          onAdded={(subscriptionIds) => void showAdded(subscriptionIds)} />
      </OverlayPresence>
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.azure.scheduledRunsReadEveryConfiguredSubscriptionAtThis")}
          onSave={(hours) => void submitSchedule(true, hours)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.azure.disconnectAzure")}
          description={t("providers.common.noNewRunStartsIncludingScheduledRunsEvery2")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={() => void confirmDisconnect()}
        />
      </OverlayPresence>
    </>
  );

  return (
    <ConnectorScreen
      provider="azure"
      health={connection.disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      facts={<AzureFacts connection={connection} />}
      overlays={overlays}
      results={{
        rows: azureTestRows(connection),
        connection: { disconnected: connection.disconnected, running, nextRunAt: connection.nextRunAt, latestRun: null },
        gap: connection.lastRun?.finishedAt && !connection.lastRun.complete ? t("providers.azure.notEverySubscriptionOrTestCouldBeRead") : null,
      }}
    >
      {connection.results.length > 0 && subscriptions.length > 1 && (
        <Region title={t("providers.azure.subscriptions")} description={t("providers.azure.eachTestSLatestResultPerSubscriptionA")}>
          <ConnectorFindingScope rows={connection.results.flatMap((subscription) => subscription.tests)}>
            <ContentStack>
              {subscriptions.map((subscription) => (
                <SubscriptionResults key={subscription.subscriptionId} subscription={subscription} />
              ))}
            </ContentStack>
          </ConnectorFindingScope>
        </Region>
      )}

      <Region
        title={t("providers.common.access")}
        description={t("providers.azure.aReadOnlyIdentityReadsEachConfiguredSubscription")}
        actions={
          <Actions>
            {canFind && (
              <Button label={t("providers.azure.find.title")} variant="secondary" onClick={() => setFindingSubscriptions(true)} />
            )}
            <Button label={t("providers.common.verifyConnection")} variant="secondary" isLoading={verification.kind === "checking"}
              onClick={() => void verify()} />
          </Actions>
        }
      >
        <Facts placement="page">
          {connection.credentialSource && (
            <MetadataListItem label={t("providers.common.signsInWith")}>{credentialLabels[connection.credentialSource]}</MetadataListItem>
          )}
          {connection.clientId && (
            <MetadataListItem label={t("providers.common.application")}>
              <Identifier value={connection.clientId} label={t("providers.common.applicationClientID")} />
            </MetadataListItem>
          )}
          {verification.kind === "ready" && verification.result.identity && (
            <MetadataListItem label={t("providers.common.identityUsed")}>
              <Identifier value={verification.result.identity} label={t("providers.common.identity")} isWhole />
            </MetadataListItem>
          )}
        </Facts>
        {(verification.kind === "ready" || verification.kind === "error") && (
          <VerificationPanel verification={verification} />
        )}
      </Region>
    </ConnectorScreen>
  );
}
