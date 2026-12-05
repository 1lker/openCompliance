import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { HStack } from "@astryxdesign/core/HStack";
import { useEffect, useState, type ReactNode } from "react";
import ScheduleDrawer, { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError, WorkspaceAccess } from "../api";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderDescription } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import type { GoogleCloudConnection as Connection, GoogleCloudProject, GoogleCloudTestResult, GoogleCloudVerification } from "./transport";
import { useGoogleCloudConnection, type Action, type ScheduleChange } from "./useGoogleCloudConnection";

const CONSEQUENCE = "Google Cloud tests cannot run until the server administrator connects a read-only service account for this workspace.";

type Row = { ruleId: string; title: string; result: GoogleCloudTestResult | undefined };

function scopeText(connection: Connection) {
  if (connection.scopeKind === "organization") return "Every project in the organization";
  return connection.scope.length === 1 ? "1 project" : `${connection.scope.length} projects`;
}

function scheduleText(schedule: Connection["schedule"]) {
  if (!schedule?.enabled) return "Not scheduled";
  return schedule.intervalHours === 1 ? "Every hour" : `Every ${schedule.intervalHours} hours`;
}

const CREDENTIAL_TITLES: Record<Exclude<GoogleCloudVerification["credential"], "accepted">, string> = {
  refused: "Google refused the credential",
  unreadable: "No Google credential could be read on the server",
  unavailable: "Google could not be reached",
};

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
      <Banner status="warning" role="status" title={CREDENTIAL_TITLES[verification.credential]}
        description={<><Link href={views["setup-check"].href} hasUnderline>Open Setup check</Link> to see what to fix on the server, then verify again.</>} />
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

function ScheduleSection({ connection, action, error, onChange }: {
  connection: Connection;
  action: Action;
  error: string;
  onChange: (change: ScheduleChange) => Promise<boolean>;
}) {
  const [editing, setEditing] = useState(false);
  const enabled = connection.schedule?.enabled ?? false;
  const intervalHours = connection.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const busy = action !== "idle";
  return (
    <Region title="Schedule" actions={
      <HStack gap={2} wrap="wrap">
        <Button label={enabled ? "Edit schedule" : "Enable schedule"} variant="secondary" isDisabled={busy}
          onClick={() => setEditing(true)} />
        {enabled && (
          <Button label="Disable schedule" variant="secondary" isLoading={action === "schedule" && !editing}
            isDisabled={busy} onClick={() => void onChange({ intervalHours, enabled: false })} />
        )}
      </HStack>
    }>
      <Panel>
        {enabled ? (
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Runs">{scheduleText(connection.schedule)}</MetadataListItem>
            <MetadataListItem label="Next run">
              {connection.schedule?.nextRunAt
                ? <DateText value={connection.schedule.nextRunAt} withTime />
                : <Text color="secondary">Not scheduled</Text>}
            </MetadataListItem>
          </MetadataList>
        ) : (
          <Text as="p" color="secondary">
            Nothing runs on a schedule until you enable one. Run now reads every project once.
          </Text>
        )}
      </Panel>
      <ScheduleDrawer
        isOpen={editing}
        enabled={enabled}
        intervalHours={intervalHours}
        busy={action === "schedule"}
        error={error}
        subtitle="Each scheduled run reads every project with the read-only service account."
        onSave={(hours) => void onChange({ intervalHours: hours, enabled: true }).then((saved) => saved && setEditing(false))}
        onClose={() => setEditing(false)}
      />
    </Region>
  );
}

export default function GoogleCloudConnection({ access, onAccessChange, onHeaderAction }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const { state, action, verification, scheduleError, refresh, verify, run, changeSchedule } =
    useGoogleCloudConnection(access, onAccessChange);
  const configured = state.kind === "ready" && state.connection.configured;

  useEffect(() => {
    onHeaderAction(configured ? (
      <Button label="Run now" variant="secondary" isLoading={action === "running"} isDisabled={action !== "idle"}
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
      <PageHeaderDescription>
        A read-only service account reads each project when you choose Run now and on the schedule you set. Every test
        records its result per project; a project that could not be read stays unproven.
      </PageHeaderDescription>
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
            <MetadataListItem label="Last run"><LastRun connection={connection} /></MetadataListItem>
          </MetadataList>
        </Panel>
        {verification && <VerificationResult verification={verification} />}
      </Region>
      <ScheduleSection connection={connection} action={action} error={scheduleError} onChange={changeSchedule} />
      <Region title="Results by project" meta={connection.projects.length === 1 ? "1 project" : `${connection.projects.length} projects`}
        description="Each test also appears in Tests, with its controls and requirements.">
        {connection.projects.length === 0 ? (
          <Text color="secondary">No results yet. Choose Run now to read every project.</Text>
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
