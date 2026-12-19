import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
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
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { views } from "../workspace-nav";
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
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const AZURE_MARK = { kind: "connector", id: "azure" } as const;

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
          {t("providers.azure.subscriptions2Count", { count, amount: connectorCount(count) })}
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

function TestTitle({ test }: { test: AzureTestResult }) {
  return <TextLink href={testHref(test.ruleId)}>{test.title}</TextLink>;
}

function ResultCell({ test }: { test: AzureTestResult }) {
  return <CheckResultBadge result={test.result} />;
}

function CoverageCell({ test }: { test: AzureTestResult }) {
  return (
    <CoverageText coverage={coverageKinds[test.coverage]}
      detail={test.coverageReasons.length > 0 ? reasonText(test.coverageReasons) : undefined} />
  );
}

function CheckedCell({ test }: { test: AzureTestResult }) {
  return <Text type="supporting"><DateText value={test.checkedAt} withTime /></Text>;
}

function SubscriptionResults({ subscription }: { subscription: AzureSubscriptionResults }) {
  const { t } = useTranslation("evidence-connectors");
  const narrowColumns: TableColumn<AzureTestResult>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (test) => (
      <TightStack>
        <TestTitle test={test} />
        <ResultCell test={test} />
        <CoverageCell test={test} />
        <CheckedCell test={test} />
      </TightStack>
    ),
  }];
  const columns: TableColumn<AzureTestResult>[] = [
    { key: "test", header: t("providers.common.test"), width: proportional(2, { minWidth: 0 }), renderCell: (test) => <TestTitle test={test} /> },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: (test) => <ResultCell test={test} /> },
    { key: "coverage", header: t("providers.common.coverage"), width: proportional(1.1, { minWidth: 0 }), renderCell: (test) => <CoverageCell test={test} /> },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1, { minWidth: 0 }), renderCell: (test) => <CheckedCell test={test} /> },
  ];
  return (
    <Region
      level={3}
      title={subscription.subscriptionName}
      meta={<MachineText type="supporting" color="secondary">{subscription.subscriptionId}</MachineText>}
    >
      <RegisterTable
        kind="log"
        aria-label={t("providers.azure.testsIn", { v0: subscription.subscriptionName })}
        data={subscription.tests}
        idKey="ruleId"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}

function NotConfigured({ connection, access, headingId }: {
  connection: Connection;
  access: WorkspaceAccess;
  headingId: string;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Page type="connection" mark={AZURE_MARK} headingId={headingId} actions={null}>
      <ConnectorNotSetUp
        provider="azure"
        labelledBy={headingId}
        consequence={t("providers.azure.theAzureSecurityTestsDoNotRunUntil")}
        access={access}
      />
      <Region title={t("providers.azure.testsThatRunOnceAzureIsConnected")} meta={t("providers.common.tests22", { v0: connection.tests.length })}>
        <Rows aria-label={t("providers.azure.azureTests")}>
          {connection.tests.map((test) => <ListItem key={test.ruleId} label={<Text>{test.title}</Text>} />)}
        </Rows>
      </Region>
    </Page>
  );
}

export default function AzureConnection({ access }: {
  access: WorkspaceAccess;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const removal = useConnectionRemoval(access, "azure");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const {
    viewState, verification, starting, savingSchedule, togglingConnection,
    retry, verify, runNow, saveSchedule, setConnectionState,
  } = useAzureConnection(access);
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const toast = useActionToast();

  const credentials = useCredentialChange(access, "azure", viewState.kind === "ready" && viewState.connection.configured && !viewState.connection.disconnected);
  if (viewState.kind === "loading") return <WorkspacePending view="azure" />;

  if (viewState.kind === "unavailable") {
    return (
      <Page type="connection" mark={AZURE_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (viewState.kind === "error") {
    return (
      <Page type="connection" mark={AZURE_MARK} actions={null}>
        <PageFailure
          kind="load"
          title={t("providers.azure.couldNotLoadTheAzureConnection")}
          description={t("providers.common.tryAgain")}
          onRetry={retry}
        />
      </Page>
    );
  }

  const { connection } = viewState;
  if (!connection.configured) return <NotConfigured connection={connection} access={access} headingId={headingId} />;

  const running = connection.lastRun?.running ?? false;
  const scheduleOn = connection.schedule?.enabled ?? false;
  const intervalHours = connection.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;

  function openSchedule() {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }

  async function submitSchedule(enabled: boolean, hours: number) {
    setScheduleError("");
    const error = await saveSchedule({ enabled, intervalHours: hours });
    if (!error) setEditingSchedule(false);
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

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label={t("providers.common.enableSchedule")} variant="secondary"
          isDisabled={savingSchedule || connection.disconnected} onClick={openSchedule} />
      )}
      <Button label={connection.lastRun ? t("providers.common.runAgain") : t("providers.common.runNow")} variant="secondary" isLoading={starting || running}
        isDisabled={connection.disconnected || running || starting} onClick={() => void runNow()} />
      <PageHeaderMenu label={t("providers.azure.azureConnectionActions")} items={[
        ...(scheduleOn ? [
          { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || connection.disconnected, onClick: openSchedule },
          { label: t("providers.common.disableSchedule"), isDisabled: savingSchedule, onClick: () => void submitSchedule(false, intervalHours) },
          { type: "divider" as const },
        ] : []),
        ...credentials.items,
        { type: "divider" as const },
        ...(connection.disconnected
          ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: () => void reconnect() }]
          : [{
            label: t("providers.common.disconnect"), variant: "destructive" as const, isDisabled: togglingConnection,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          }]),
        ...removal.items(connection.disconnected),
      ]} />
    </>
  );

  const notice = connection.disconnected ? (
    <Banner
      status="warning"
      title={t("providers.azure.azureIsDisconnected2")}
      description={t("providers.azure.scheduledRunsAreStoppedAndEarlierResultsStay")}
      endContent={<ActionLink href={views.connectors.href} label={t("providers.common.openConnectors")} />}
    />
  ) : undefined;

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider="azure" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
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
    <Page
      type="connection"
      mark={AZURE_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={notice}
      facts={<AzureFacts connection={connection} />}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={t("providers.azure.subscriptionTests", { count: connection.subscriptions.length, amount: connectorCount(connection.subscriptions.length), tests: connectorCount(connection.tests.length) })}
        description={t("providers.azure.eachTestSLatestResultPerSubscriptionA")}
      >
        {connection.results.length === 0 ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={running
              ? t("providers.azure.resultsAppearHereWhenTheRunFinishes")
              : scheduleOn
                ? t("providers.azure.theFirstScheduledRunRecordsAResultFor")
                : t("providers.azure.runNowOrEnableTheScheduleToRecord")}
          >
            {running ? t("providers.azure.theFirstRunIsInProgress") : t("providers.common.noResultsYet")}
          </EmptyState>
        ) : (
          <ContentStack>
            {connection.results.map((subscription) => (
              <SubscriptionResults key={subscription.subscriptionId} subscription={subscription} />
            ))}
          </ContentStack>
        )}
      </Region>

      <Region
        title={t("providers.common.access")}
        description={t("providers.azure.aReadOnlyIdentityReadsEachConfiguredSubscription")}
        actions={
          <Button label={t("providers.common.verifyConnection")} variant="secondary" isLoading={verification.kind === "checking"}
            onClick={() => void verify()} />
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
    </Page>
  );
}
