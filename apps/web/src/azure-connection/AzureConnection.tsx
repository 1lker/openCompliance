import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { reasonText, testHref } from "../test-catalog/display";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderActions, PageHeaderMenu, PageHeaderStatus, usePageHeadingId } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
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
      <VStack gap={0.5}>
        <Text>Started <DateText value={run.startedAt} withTime /></Text>
        <CoverageText coverage="not_assessed" detail="The run stopped before it finished. Run it again." />
      </VStack>
    );
  }
  return (
    <VStack gap={0.5}>
      <Text><DateText value={run.finishedAt} withTime /></Text>
      <CoverageText coverage={run.complete ? "covered" : "partial"}
        detail={run.complete ? undefined : "Not every subscription or test could be read"} />
    </VStack>
  );
}

function AzureFacts({ connection }: { connection: Connection }) {
  const { schedule } = connection;
  const count = connection.subscriptions.length;
  return (
    <section aria-label="Connection">
      <Panel>
        <ConnectionFacts>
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
        </ConnectionFacts>
      </Panel>
    </section>
  );
}

function VerificationResult({ result }: { result: AzureVerification }) {
  const credential = credentialStates[result.credential];
  return (
    <VStack gap={2}>
      <Text type="supporting" color="secondary">
        Verified <DateText value={result.checkedAt} withTime /> with {credentialLabels[result.credentialSource].toLowerCase()}
      </Text>
      <ConnectorHealthText state={credential.state} reason={credential.reason} />
      {result.subscriptions.length > 0 && (
        <List hasDividers edge="flush" aria-label="Subscriptions verified">
          {result.subscriptions.map((subscription) => {
            const access = accessStates[subscription.access];
            const missing = subscription.missingPermissions;
            return (
              <ListItem
                key={subscription.subscriptionId}
                label={<bdi>{subscription.subscriptionName}</bdi>}
                description={
                  <VStack gap={0.5}>
                    <ConnectorHealthText
                      state={missing.length > 0 ? "degraded" : access.state}
                      reason={missing.length > 0 ? `Missing ${missing.join(", ")}` : access.reason}
                    />
                    {subscription.access === "readable" && !subscription.permissionsRead && (
                      <Text type="supporting">Its permissions could not be read, so they were not compared.</Text>
                    )}
                  </VStack>
                }
              />
            );
          })}
        </List>
      )}
    </VStack>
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
  const isNarrow = useIsNarrow();
  const columns: TableColumn<AzureTestResult>[] = isNarrow
    ? [{
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (test) => (
        <VStack gap={1}>
          <TestTitle test={test} />
          <ResultCell test={test} />
          <CoverageCell test={test} />
          <CheckedCell test={test} />
        </VStack>
      ),
    }]
    : [
      { key: "test", header: "Test", width: proportional(2, { minWidth: 0 }), renderCell: (test) => <TestTitle test={test} /> },
      { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: (test) => <ResultCell test={test} /> },
      { key: "coverage", header: "Coverage", width: proportional(1.1, { minWidth: 0 }), renderCell: (test) => <CoverageCell test={test} /> },
      { key: "checked", header: "Checked", width: proportional(1, { minWidth: 0 }), renderCell: (test) => <CheckedCell test={test} /> },
    ];
  return (
    <Region
      level={3}
      title={subscription.subscriptionName}
      description={<Identifier value={subscription.subscriptionId} label="subscription ID" />}
    >
      <Table aria-label={`Tests in ${subscription.subscriptionName}`} data={subscription.tests} idKey="ruleId"
        density="compact" dividers="rows" hasHover verticalAlign="middle" columns={columns} />
    </Region>
  );
}

function NotConfigured({ connection, access, headingId }: {
  connection: Connection;
  access: WorkspaceAccess;
  headingId: string | undefined;
}) {
  return (
    <VStack gap={5}>
      <NotSetUp
        capability="Azure"
        labelledBy={headingId}
        consequence="The Azure security tests do not run until the server has Azure settings for this workspace."
        access={access}
      />
      <Region title="Tests that run once Azure is connected" meta={`${connection.tests.length} tests`}>
        <Panel>
          <List hasDividers edge="flush" aria-label="Azure tests">
            {connection.tests.map((test) => <ListItem key={test.ruleId} label={test.title} />)}
          </List>
        </Panel>
      </Region>
    </VStack>
  );
}

export default function AzureConnection({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const headingId = usePageHeadingId();
  const {
    viewState, verification, starting, savingSchedule, togglingConnection,
    retry, verify, runNow, saveSchedule, setConnectionState,
  } = useAzureConnection(access, onAccessChange);
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const toast = useActionToast();

  if (viewState.kind === "loading") return <WorkspacePending view="azure" />;

  if (viewState.kind === "unavailable") {
    return (
      <Banner
        status="warning"
        title="The Azure connection is not available"
        description="Only an operator of this workspace can see the Azure connection."
      />
    );
  }

  if (viewState.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title="Could not load the Azure connection"
        description="Try again."
        endContent={<Button label="Retry" onClick={retry} />}
      />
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

  return (
    <VStack gap={6}>
      <PageHeaderStatus>
        <ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />
      </PageHeaderStatus>
      <PageHeaderActions>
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
          { label: "Open Setup check", href: views["setup-check"].href },
          { label: "Manage connectors", href: views.connectors.href },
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
      </PageHeaderActions>
      {connection.disconnected && (
        <Banner
          status="warning"
          title="Azure is disconnected"
          description="Scheduled runs are stopped and earlier results stay. Reconnect Azure on Connectors to run the tests again."
          endContent={<Link href={views.connectors.href} hasUnderline>Open Connectors</Link>}
        />
      )}

      <AzureFacts connection={connection} />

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
          <VStack gap={5}>
            {connection.results.map((subscription) => (
              <SubscriptionResults key={subscription.subscriptionId} subscription={subscription} />
            ))}
          </VStack>
        )}
      </Region>

      <ActionRegion
        title="Access"
        description="A read-only identity reads each configured subscription. Open Compliance keeps no Azure token."
        actions={
          <Button label="Verify connection" variant="secondary" isLoading={verification.kind === "checking"}
            onClick={() => void verify()} />
        }
      >
        <Panel layout="rows">
          <div>
            <ConnectionFacts>
              {connection.credentialSource && (
                <MetadataListItem label="Signs in with">{credentialLabels[connection.credentialSource]}</MetadataListItem>
              )}
              {connection.clientId && (
                <MetadataListItem label="Application">
                  <Identifier value={connection.clientId} label="application client ID" />
                </MetadataListItem>
              )}
            </ConnectionFacts>
          </div>
          {(verification.kind === "ready" || verification.kind === "error") && (
            <div><VerificationPanel verification={verification} /></div>
          )}
        </Panel>
      </ActionRegion>

      {editingSchedule && (
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle="Scheduled runs read every configured subscription at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => void submitSchedule(true, hours)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !togglingConnection) setConfirmingDisconnect(false); }}
          title="Disconnect Azure?"
          description={[
            disconnectError,
            "No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later.",
          ].filter(Boolean).join(" ")}
          actionLabel="Disconnect"
          isActionLoading={togglingConnection}
          onAction={() => void confirmDisconnect()}
        />
      )}
    </VStack>
  );
}
