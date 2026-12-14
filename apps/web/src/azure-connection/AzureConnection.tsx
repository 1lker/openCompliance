import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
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

const AZURE_MARK = { kind: "connector", id: "azure" } as const;

const credentialLabels: Record<AzureCredentialSource, string> = {
  client_secret: "Client secret file",
  client_certificate: "Client certificate file",
  azure_cli: "Azure CLI login",
};

const coverageKinds: Record<AzureTestResult["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

const credentialStates: Record<AzureVerification["credential"], { state: ConnectionHealthState; reason?: string }> = {
  accepted: { state: "verified", reason: "Credential accepted" },
  unreadable: { state: "failing", reason: "The credential cannot be read on the server" },
  refused: { state: "failing", reason: "Azure refused the credential" },
  unavailable: { state: "degraded", reason: "Azure sign-in could not be reached" },
};

const accessStates: Record<AzureSubscriptionAccess, { state: ConnectionHealthState; reason: string }> = {
  readable: { state: "verified", reason: "Readable" },
  unreadable: { state: "failing", reason: "Not readable by this identity" },
  other_tenant: { state: "failing", reason: "In another tenant, so it is not read" },
  not_enabled: { state: "degraded", reason: "Not enabled, so its resources are not read" },
};

function LatestRun({ connection }: { connection: Connection }) {
  const run = connection.lastRun;
  if (!run) return <Text>No run yet</Text>;
  if (run.running) return <Text>Running since <DateText value={run.startedAt} withTime /></Text>;
  if (!run.finishedAt) {
    return (
      <TightStack>
        <Text>Started <DateText value={run.startedAt} withTime /></Text>
        <CoverageText coverage="not_assessed" detail="The run stopped before it finished. Run it again." />
      </TightStack>
    );
  }
  return (
    <TightStack>
      <Text><DateText value={run.finishedAt} withTime /></Text>
      <CoverageText coverage={run.complete ? "covered" : "partial"}
        detail={run.complete ? undefined : "Not every subscription or test could be read"} />
    </TightStack>
  );
}

function AzureFacts({ connection }: { connection: Connection }) {
  const { schedule } = connection;
  const count = connection.subscriptions.length;
  return (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Subscriptions">
          {count === 1 ? "1 subscription" : `${count} subscriptions`}
        </MetadataListItem>
        <MetadataListItem label="Schedule">
          {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run"><LatestRun connection={connection} /></MetadataListItem>
        <MetadataListItem label="Next run">
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : connection.disconnected ? "Stopped" : "Not scheduled"}
        </MetadataListItem>
        {connection.tenantId && (
          <MetadataListItem label="Tenant">
            <Identifier value={connection.tenantId} label="tenant ID" />
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );
}

function VerificationResult({ result }: { result: AzureVerification }) {
  const credential = credentialStates[result.credential];
  return (
    <ContentStack>
      <TightStack>
        <Text type="supporting" color="secondary">
          Verified <DateText value={result.checkedAt} withTime /> with {credentialLabels[result.credentialSource].toLowerCase()}
        </Text>
        <ConnectorHealthText state={credential.state} reason={credential.reason} />
      </TightStack>
      {result.subscriptions.length > 0 && (
        <Rows aria-label="Subscriptions verified">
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
                      reason={missing.length > 0 ? `Missing ${missing.join(", ")}` : access.reason}
                    />
                    {subscription.access === "readable" && !subscription.permissionsRead && (
                      <Text color="secondary">Its permissions could not be read, so they were not compared.</Text>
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
  if (verification.kind === "error") {
    return (
      <Banner
        status="warning"
        role="alert"
        title="The Azure connection could not be verified"
        description="Azure could not be reached. Try again."
      />
    );
  }
  if (verification.kind !== "ready") return null;
  return <VerificationResult result={verification.result} />;
}

function TestTitle({ test }: { test: AzureTestResult }) {
  return <Link href={testHref(test.ruleId)} hasUnderline>{test.title}</Link>;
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
  const narrowColumns: TableColumn<AzureTestResult>[] = [{
    key: "test",
    header: "Test",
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
    { key: "test", header: "Test", width: proportional(2, { minWidth: 0 }), renderCell: (test) => <TestTitle test={test} /> },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: (test) => <ResultCell test={test} /> },
    { key: "coverage", header: "Coverage", width: proportional(1.1, { minWidth: 0 }), renderCell: (test) => <CoverageCell test={test} /> },
    { key: "checked", header: "Checked", width: proportional(1, { minWidth: 0 }), renderCell: (test) => <CheckedCell test={test} /> },
  ];
  return (
    <Region
      level={3}
      title={subscription.subscriptionName}
      meta={<MachineText type="supporting" color="secondary">{subscription.subscriptionId}</MachineText>}
    >
      <RegisterTable
        kind="log"
        aria-label={`Tests in ${subscription.subscriptionName}`}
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
  return (
    <Page type="connection" mark={AZURE_MARK} headingId={headingId} actions={null}>
      <ConnectorNotSetUp
        provider="azure"
        labelledBy={headingId}
        consequence="The Azure security tests do not run until the server has Azure settings for this workspace."
        access={access}
      />
      <Region title="Tests that run once Azure is connected" meta={`${connection.tests.length} tests`}>
        <Rows aria-label="Azure tests">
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

  if (viewState.kind === "loading") return <WorkspacePending view="azure" />;

  if (viewState.kind === "unavailable") {
    return (
      <Page type="connection" mark={AZURE_MARK} actions={null}>
        <PageFailure
          kind="denied"
          announcement="status"
          title="The Azure connection is not available"
          description="Only an operator of this workspace can see the Azure connection."
        />
      </Page>
    );
  }

  if (viewState.kind === "error") {
    return (
      <Page type="connection" mark={AZURE_MARK} actions={null}>
        <PageFailure
          kind="load"
          title="Could not load the Azure connection"
          description="Try again."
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
        <Button label="Enable schedule" variant="secondary"
          isDisabled={savingSchedule || connection.disconnected} onClick={openSchedule} />
      )}
      <Button label={connection.lastRun ? "Run again" : "Run now"} variant="secondary" isLoading={starting || running}
        isDisabled={connection.disconnected || running || starting} onClick={() => void runNow()} />
      <PageHeaderMenu label="Azure connection actions" items={[
        ...(scheduleOn ? [
          { label: "Edit schedule", isDisabled: savingSchedule || connection.disconnected, onClick: openSchedule },
          { label: "Disable schedule", isDisabled: savingSchedule, onClick: () => void submitSchedule(false, intervalHours) },
          { type: "divider" as const },
        ] : []),
        ...connectionHeaderLinks,
        { type: "divider" as const },
        ...(connection.disconnected
          ? [{ label: "Reconnect", isDisabled: togglingConnection, onClick: () => void reconnect() }]
          : [{
            label: "Disconnect", variant: "destructive" as const, isDisabled: togglingConnection,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          }]),
      ]} />
    </>
  );

  const notice = connection.disconnected ? (
    <Banner
      status="warning"
      title="Azure is disconnected"
      description="Scheduled runs are stopped and earlier results stay. Reconnect Azure on Connectors to run the tests again."
      endContent={<Link href={views.connectors.href} hasUnderline>Open Connectors</Link>}
    />
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle="Scheduled runs read every configured subscription at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => void submitSchedule(true, hours)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Azure?"
          description="No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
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
        title="Tests"
        meta={`${connection.subscriptions.length} ${connection.subscriptions.length === 1 ? "subscription" : "subscriptions"} · ${connection.tests.length} tests`}
        description="Each test's latest result per subscription. A subscription that could not be read leaves its tests at insufficient evidence."
      >
        {connection.results.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={running ? "The first run is in progress" : "No results yet"}
            description={running
              ? "Results appear here when the run finishes."
              : scheduleOn
                ? "The first scheduled run records a result for each test and subscription."
                : "Run now, or enable the schedule, to record a result for each test and subscription."}
          />
        ) : (
          <ContentStack>
            {connection.results.map((subscription) => (
              <SubscriptionResults key={subscription.subscriptionId} subscription={subscription} />
            ))}
          </ContentStack>
        )}
      </Region>

      <Region
        title="Access"
        description="A read-only identity reads each configured subscription. Open Compliance keeps no Azure token."
        actions={
          <Button label="Verify connection" variant="secondary" isLoading={verification.kind === "checking"}
            onClick={() => void verify()} />
        }
      >
        <Facts placement="page">
          {connection.credentialSource && (
            <MetadataListItem label="Signs in with">{credentialLabels[connection.credentialSource]}</MetadataListItem>
          )}
          {connection.clientId && (
            <MetadataListItem label="Application">
              <Identifier value={connection.clientId} label="application client ID" />
            </MetadataListItem>
          )}
          {verification.kind === "ready" && verification.result.identity && (
            <MetadataListItem label="Identity used">
              <Identifier value={verification.result.identity} label="identity" isWhole />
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
