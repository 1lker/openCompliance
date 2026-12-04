import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { NotSetUp } from "../ui/NotSetUp";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { GoogleCloudConnection as Connection, GoogleCloudProject, GoogleCloudTestResult, GoogleCloudVerification } from "./transport";
import { useGoogleCloudConnection } from "./useGoogleCloudConnection";

const CONSEQUENCE = "Google Cloud tests cannot run until the server administrator connects a read-only service account for this workspace.";

type Row = { ruleId: string; title: string; result: GoogleCloudTestResult | undefined };

function scopeText(connection: Connection) {
  if (connection.scopeKind === "organization") return "Every project in the organization";
  return connection.scope.length === 1 ? "1 project" : `${connection.scope.length} projects`;
}

function scheduleText(hours: number | null) {
  if (hours === null) return "Not scheduled";
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
}

function LastRun({ connection }: { connection: Connection }) {
  const run = connection.lastRun;
  if (!run) return <Text color="secondary">No run yet</Text>;
  if (!run.finishedAt) {
    return <Text>Running since <DateText value={run.startedAt} withTime /></Text>;
  }
  return (
    <VStack gap={1}>
      <DateText value={run.finishedAt} withTime />
      <Text type="supporting" color="secondary">
        {run.complete ? "Read every project in full" : "Some projects or tests could not be read in full"}
      </Text>
    </VStack>
  );
}

function ResultCell({ result }: { result: GoogleCloudTestResult | undefined }) {
  if (!result) return <CheckResultBadge result="not_run" />;
  return (
    <VStack gap={1}>
      <CheckResultBadge result={result.result} />
      {result.coverageReasons.length > 0 && (
        <Text type="supporting" color="secondary">{reasonText(result.coverageReasons)}</Text>
      )}
    </VStack>
  );
}

function ProjectResults({ project, tests }: { project: GoogleCloudProject; tests: Connection["tests"] }) {
  const rows: Row[] = tests.map((test) => ({
    ruleId: test.ruleId,
    title: test.title,
    result: project.tests.find((result) => result.ruleId === test.ruleId),
  }));
  const columns: TableColumn<Row>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(3),
      renderCell: (row) => <Link href={testHref(row.ruleId)}>{row.title}</Link>,
    },
    { key: "result", header: "Result", width: pixel(220), renderCell: (row) => <ResultCell result={row.result} /> },
    {
      key: "checked",
      header: "Checked",
      width: pixel(200),
      renderCell: (row) => row.result ? <DateText value={row.result.checkedAt} withTime /> : <Text color="secondary">Not run yet</Text>,
    },
  ];
  return (
    <Region level={3} title={project.projectName} meta={<Identifier value={project.projectId} label="Project ID" />}>
      <Panel layout="flush">
        <Table aria-label={`Google Cloud tests for ${project.projectName}`} columns={columns} data={rows} idKey="ruleId" />
      </Panel>
    </Region>
  );
}

function VerificationResult({ verification }: { verification: GoogleCloudVerification }) {
  if (verification.credential !== "accepted") {
    return (
      <Banner status="warning" role="status" title="Google refused the service account"
        description="Open Setup check to see what the server could not read, then verify again." />
    );
  }
  const missing = verification.projects.filter((project) => !project.reachable || project.missingPermissions.length > 0);
  if (missing.length === 0 && verification.projectsComplete) {
    return <Text color="secondary">Every project grants each permission the tests need.</Text>;
  }
  return (
    <Panel as="ul" layout="rows" aria-label="Projects with missing access">
      {missing.map((project) => (
        <li key={project.projectId}>
          <VStack gap={1}>
            <Text weight="semibold">{project.projectName}</Text>
            <Text type="supporting" color="secondary">
              {project.reachable
                ? `Missing: ${project.missingPermissions.join(", ")}`
                : "Google did not answer the permission check for this project."}
            </Text>
          </VStack>
        </li>
      ))}
      {!verification.projectsComplete && (
        <li><Text type="supporting" color="secondary">Not every project in the organization could be listed.</Text></li>
      )}
    </Panel>
  );
}

export default function GoogleCloudConnection({ access, onAccessChange, onHeaderAction }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const { state, action, verification, refresh, verify, run } = useGoogleCloudConnection(access, onAccessChange);
  const configured = state.kind === "ready" && state.connection.configured;

  useEffect(() => {
    onHeaderAction(configured ? (
      <Button label="Run now" variant="primary" isLoading={action === "running"} isDisabled={action !== "idle"}
        onClick={() => void run()} />
    ) : null);
  }, [configured, action, run, onHeaderAction]);

  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  if (state.kind === "loading") return <WorkspacePending view="google-cloud" />;
  if (state.kind === "error") {
    return (
      <Banner status="error" role="alert" title={<Heading level={2}>Could not load Google Cloud</Heading>}
        description="The connection could not be read. Try again." endContent={<Button label="Retry" onClick={() => void refresh()} />} />
    );
  }
  const { connection } = state;
  if (!connection.configured) {
    return <NotSetUp capability="Google Cloud" consequence={CONSEQUENCE} access={access} headingLevel={2} />;
  }
  return (
    <VStack gap={6}>
      <Text as="p" color="secondary">
        A read-only service account reads each project on a schedule. Every test records its result per project; a
        project that could not be read stays unproven.
      </Text>
      {state.refreshFailed && (
        <Banner status="warning" role="status" title="Google Cloud could not be refreshed"
          description={<>Showing results loaded at <DateText value={state.loadedAt} withTime />.</>}
          endContent={<Button label="Retry" onClick={() => void refresh()} />} />
      )}
      <Region title="Connection" actions={
        <Button label="Verify connection" variant="secondary" isLoading={action === "verifying"}
          isDisabled={action !== "idle"} onClick={() => void verify()} />
      }>
        <Panel>
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Health"><ConnectorHealthText state={connection.health} /></MetadataListItem>
            <MetadataListItem label="Scope">
              <VStack gap={1}>
                <Text>{scopeText(connection)}</Text>
                {connection.scopeKind === "organization" && connection.scope[0] && (
                  <Identifier value={connection.scope[0]} label="Organization ID" />
                )}
              </VStack>
            </MetadataListItem>
            <MetadataListItem label="Service account">
              {connection.serviceAccount
                ? <Identifier value={connection.serviceAccount} label="Service account" />
                : <Text>Key file on the server</Text>}
            </MetadataListItem>
            <MetadataListItem label="Schedule">{scheduleText(connection.intervalHours)}</MetadataListItem>
            <MetadataListItem label="Last run"><LastRun connection={connection} /></MetadataListItem>
            <MetadataListItem label="Next run">
              {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime /> : <Text color="secondary">Not scheduled</Text>}
            </MetadataListItem>
          </MetadataList>
        </Panel>
        {verification && <VerificationResult verification={verification} />}
      </Region>
      <Region title="Results by project" meta={connection.projects.length === 1 ? "1 project" : `${connection.projects.length} projects`}
        description="Each test also appears in Tests, with its controls and requirements.">
        {connection.projects.length === 0 ? (
          <Text color="secondary">No results yet. The first scheduled run starts within a minute of the server starting, or choose Run now.</Text>
        ) : (
          <VStack gap={5}>
            {connection.projects.map((project) => (
              <ProjectResults key={project.projectId} project={project} tests={connection.tests} />
            ))}
          </VStack>
        )}
      </Region>
    </VStack>
  );
}
