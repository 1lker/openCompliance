import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { reasonText } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { NotSetUp } from "../ui/NotSetUp";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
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

function intervalText(hours: number) {
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
}

function LatestRun({ connection }: { connection: Connection }) {
  const run = connection.lastRun;
  if (!run) return <Text>No run yet</Text>;
  if (!run.finishedAt) return <Text>Running since <DateText value={run.startedAt} withTime /></Text>;
  return (
    <VStack gap={0.5}>
      <Text><DateText value={run.finishedAt} withTime /></Text>
      <CoverageText coverage={run.complete ? "covered" : "partial"}
        detail={run.complete ? undefined : "Not every subscription or test could be read"} />
    </VStack>
  );
}

function ConnectionFacts({ connection }: { connection: Connection }) {
  return (
    <MetadataList label={{ position: "top" }}>
      <MetadataListItem label="Connection">
        <ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />
      </MetadataListItem>
      {connection.tenantId && (
        <MetadataListItem label="Tenant">
          <Identifier value={connection.tenantId} label="tenant ID" />
        </MetadataListItem>
      )}
      {connection.credentialSource && (
        <MetadataListItem label="Signs in with">{credentialLabels[connection.credentialSource]}</MetadataListItem>
      )}
      {connection.clientId && (
        <MetadataListItem label="Application">
          <Identifier value={connection.clientId} label="application client ID" />
        </MetadataListItem>
      )}
      {connection.intervalHours !== null && (
        <MetadataListItem label="Schedule">{intervalText(connection.intervalHours)}</MetadataListItem>
      )}
      <MetadataListItem label="Latest run"><LatestRun connection={connection} /></MetadataListItem>
      <MetadataListItem label="Next run">
        {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
          : connection.disconnected ? "Stopped" : "Not scheduled"}
      </MetadataListItem>
    </MetadataList>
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
  return <Text>{test.title}</Text>;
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
      { key: "test", header: "Test", width: proportional(2), renderCell: (test) => <TestTitle test={test} /> },
      { key: "result", header: "Result", width: proportional(1), renderCell: (test) => <ResultCell test={test} /> },
      { key: "coverage", header: "Coverage", width: proportional(1.2), renderCell: (test) => <CoverageCell test={test} /> },
      { key: "checked", header: "Checked", width: proportional(1), renderCell: (test) => <CheckedCell test={test} /> },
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

function NotConfigured({ connection, access }: { connection: Connection; access: WorkspaceAccess }) {
  return (
    <VStack gap={5}>
      <NotSetUp
        capability="Azure connection"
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
  const { viewState, verification, starting, retry, verify, runNow } = useAzureConnection(access, onAccessChange);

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
  if (!connection.configured) return <NotConfigured connection={connection} access={access} />;

  const running = connection.lastRun !== null && connection.lastRun.finishedAt === null;
  return (
    <VStack gap={6}>
      {connection.disconnected && (
        <Banner
          status="warning"
          title="Azure is disconnected"
          description="Scheduled runs are stopped and earlier results stay. Reconnect Azure on Connections to run the tests again."
          endContent={<Link href={views.connectors.href} hasUnderline>Open Connections</Link>}
        />
      )}

      <Region
        title="Connection"
        description="A read-only identity reads each configured subscription. Open Compliance keeps no Azure token."
        actions={
          <Button label="Verify connection" variant="secondary" isLoading={verification.kind === "checking"}
            onClick={() => void verify()} />
        }
      >
        <Panel layout="rows">
          <div><ConnectionFacts connection={connection} /></div>
          {(verification.kind === "ready" || verification.kind === "error") && (
            <div><VerificationPanel verification={verification} /></div>
          )}
        </Panel>
      </Region>

      <Region
        title="Results"
        meta={`${connection.subscriptions.length} ${connection.subscriptions.length === 1 ? "subscription" : "subscriptions"} · ${connection.tests.length} tests`}
        description="Each test's latest result per subscription. A subscription that could not be read leaves its tests at insufficient evidence."
        actions={
          <Button label={connection.lastRun ? "Run again" : "Run now"} variant="secondary" isLoading={starting}
            isDisabled={connection.disconnected || running} onClick={() => void runNow()} />
        }
      >
        {connection.results.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={running ? "The first run is in progress" : "No results yet"}
            description={running
              ? "Results appear here when the run finishes."
              : "The first scheduled run records a result for each test and subscription."}
          />
        ) : (
          <VStack gap={5}>
            {connection.results.map((subscription) => (
              <SubscriptionResults key={subscription.subscriptionId} subscription={subscription} />
            ))}
          </VStack>
        )}
      </Region>
    </VStack>
  );
}
