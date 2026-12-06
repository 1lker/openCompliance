import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { reasonText, testHref } from "../test-catalog/display";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderMenu, PageHeaderStatus, usePageHeadingId } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import type {
  GoogleCloudConnection as Connection,
  GoogleCloudProject,
  GoogleCloudTestResult,
  GoogleCloudVerification,
} from "./transport";
import { useGoogleCloudConnection } from "./useGoogleCloudConnection";

const CONSEQUENCE = "Google Cloud tests cannot run until the server administrator connects a read-only service account for this workspace.";
const SCHEDULE_SUBTITLE = "Each scheduled run reads every project with the read-only service account.";

type ProjectRow = { ruleId: string; title: string; result: GoogleCloudTestResult | undefined };
type SummaryRow = {
  ruleId: string;
  title: string;
  outcome: CheckResult;
  detail: string | undefined;
  checkedAt: string | null;
};

const CREDENTIAL_TITLES: Record<Exclude<GoogleCloudVerification["credential"], "accepted">, string> = {
  refused: "Google refused the credential",
  unreadable: "No Google credential could be read on the server",
  unavailable: "Google could not be reached",
};

const CREDENTIAL_LABELS: Record<NonNullable<Connection["credentialSource"]>, string> = {
  application_default: "Application default credentials",
  key_file: "Key file on the server",
};

function scopeText(connection: Connection) {
  if (connection.scopeKind === "organization") return "Every project in the organization";
  return connection.scope.length === 1 ? "1 project" : `${connection.scope.length} projects`;
}

function summarizeTest(ruleId: string, title: string, projects: readonly GoogleCloudProject[]): SummaryRow {
  const results = projects
    .map((project) => project.tests.find((item) => item.ruleId === ruleId))
    .filter((item): item is GoogleCloudTestResult => item !== undefined);
  if (results.length === 0) {
    return { ruleId, title, outcome: "not_run", detail: undefined, checkedAt: null };
  }
  const failed = results.filter((item) => item.result === "failed").length;
  const insufficient = results.filter((item) => item.result === "insufficient_evidence").length;
  const passed = results.filter((item) => item.result === "passed").length;
  const outcome: CheckResult = failed > 0
    ? "failed"
    : insufficient > 0
      ? "insufficient_evidence"
      : passed > 0
        ? "passed"
        : "not_applicable";
  let detail: string | undefined;
  if (projects.length > 1) {
    const parts: string[] = [];
    if (failed > 0) parts.push(`${failed} failed`);
    if (insufficient > 0) parts.push(`${insufficient} insufficient`);
    if (passed > 0) parts.push(`${passed} passed`);
    const notRun = projects.length - results.length;
    if (notRun > 0) parts.push(`${notRun} not run`);
    detail = parts.join(" · ");
  } else if (results[0]!.coverageReasons.length > 0) {
    detail = reasonText(results[0]!.coverageReasons);
  }
  const checkedAt = results.map((item) => item.checkedAt).sort().at(-1) ?? null;
  return { ruleId, title, outcome, detail, checkedAt };
}

function LastRun({ connection }: { connection: Connection }) {
  const run = connection.lastRun;
  if (!run) return <Text color="secondary">No run yet</Text>;
  if (!run.finishedAt) {
    return (
      <VStack gap={0.5}>
        <LifecycleText kind="connector_run" state="running" />
        <Text type="supporting" color="secondary">Started <DateText value={run.startedAt} withTime /></Text>
      </VStack>
    );
  }
  return <DateText value={run.finishedAt} withTime />;
}

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function PageNotice({
  refreshFailed,
  loadedAt,
  verification,
  lastRun,
  onRetry,
}: {
  refreshFailed: boolean;
  loadedAt: string;
  verification: GoogleCloudVerification | null;
  lastRun: Connection["lastRun"];
  onRetry: () => void;
}) {
  if (refreshFailed) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Google Cloud could not be refreshed"
        description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={onRetry} />}
      />
    );
  }
  if (verification && verification.credential !== "accepted") {
    return (
      <Banner
        status="warning"
        role="status"
        title={CREDENTIAL_TITLES[verification.credential]}
        description={<><Link href={views["setup-check"].href} hasUnderline>Open Setup check</Link> to see what to fix on the server, then verify again.</>}
      />
    );
  }
  const missingProjects = verification
    ? verification.projects.filter((project) => !project.reachable || project.missingPermissions.length > 0)
    : [];
  if (verification && (missingProjects.length > 0 || !verification.projectsComplete)) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Some projects are missing permissions"
        description="See Access below for each project that needs permissions granted."
      />
    );
  }
  if (lastRun?.finishedAt && !lastRun.complete) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Not every project or test could be read in full"
        description="Some projects or tests could not be read in the last run. Unread results stay unproven."
      />
    );
  }
  return null;
}

function ResultCell({ result }: { result: GoogleCloudTestResult | undefined }) {
  if (!result) return <CheckResultBadge result="not_run" />;
  return (
    <VStack gap={0.5}>
      <CheckResultBadge result={result.result} />
      {result.coverageReasons.length > 0 && (
        <Text type="supporting" color="secondary">{reasonText(result.coverageReasons)}</Text>
      )}
    </VStack>
  );
}

function TestsSummaryTable({
  tests,
  projects,
  narrow,
}: {
  tests: Connection["tests"];
  projects: readonly GoogleCloudProject[];
  narrow: boolean;
}) {
  const rows = tests.map((test) => summarizeTest(test.ruleId, test.title, projects));
  const columns: TableColumn<SummaryRow>[] = narrow
    ? [{
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (row) => (
        <VStack gap={1}>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          <VStack gap={0.5}>
            <CheckResultBadge result={row.outcome} />
            {row.detail && <Text type="supporting" color="secondary">{row.detail}</Text>}
          </VStack>
          {row.checkedAt && (
            <Text type="supporting" color="secondary"><DateText value={row.checkedAt} withTime /></Text>
          )}
        </VStack>
      ),
    }]
    : [
      {
        key: "test",
        header: "Test",
        width: proportional(2.2, { minWidth: 0 }),
        renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
      },
      {
        key: "result",
        header: "Result",
        width: pixel(CHECK_RESULT_COLUMN_WIDTH),
        renderCell: (row) => (
          <VStack gap={0.5}>
            <CheckResultBadge result={row.outcome} />
            {row.detail && <Text type="supporting" color="secondary">{row.detail}</Text>}
          </VStack>
        ),
      },
      {
        key: "checked",
        header: "Checked",
        width: proportional(1, { minWidth: 0 }),
        renderCell: (row) => (
          row.checkedAt ? <DateText value={row.checkedAt} withTime /> : <Text color="secondary">Not run yet</Text>
        ),
      },
    ];
  return (
    <Table
      aria-label="Google Cloud tests"
      columns={columns}
      data={rows}
      idKey="ruleId"
      density="compact"
      dividers="rows"
      hasHover
      verticalAlign="middle"
    />
  );
}

function ProjectResults({
  project,
  tests,
  narrow,
}: {
  project: GoogleCloudProject;
  tests: Connection["tests"];
  narrow: boolean;
}) {
  const rows: ProjectRow[] = tests.map((test) => ({
    ruleId: test.ruleId,
    title: test.title,
    result: project.tests.find((result) => result.ruleId === test.ruleId),
  }));
  const columns: TableColumn<ProjectRow>[] = narrow
    ? [{
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (row) => (
        <VStack gap={1}>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          <ResultCell result={row.result} />
          {row.result && (
            <Text type="supporting" color="secondary"><DateText value={row.result.checkedAt} withTime /></Text>
          )}
        </VStack>
      ),
    }]
    : [
      {
        key: "test",
        header: "Test",
        width: proportional(2.2, { minWidth: 0 }),
        renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
      },
      {
        key: "result",
        header: "Result",
        width: pixel(CHECK_RESULT_COLUMN_WIDTH),
        renderCell: (row) => <ResultCell result={row.result} />,
      },
      {
        key: "checked",
        header: "Checked",
        width: proportional(1, { minWidth: 0 }),
        renderCell: (row) => (
          row.result ? <DateText value={row.result.checkedAt} withTime /> : <Text color="secondary">Not run yet</Text>
        ),
      },
    ];
  return (
    <Region
      level={3}
      title={project.projectName}
      meta={<Text className="oc-machine-text">{project.projectId}</Text>}
    >
      <Table
        aria-label={`Google Cloud tests for ${project.projectName}`}
        columns={columns}
        data={rows}
        idKey="ruleId"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="middle"
      />
    </Region>
  );
}

function VerificationAccess({ verification }: { verification: GoogleCloudVerification }) {
  if (verification.credential !== "accepted") return null;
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
  const { state, action, verification, scheduleError, refresh, verify, run, changeSchedule } =
    useGoogleCloudConnection(access, onAccessChange);
  const headingId = usePageHeadingId();
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setEditingSchedule(true);
  }, [toast]);

  const configured = state.kind === "ready" && state.connection.configured;
  const schedule = state.kind === "ready" ? state.connection.schedule : null;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const busy = action !== "idle";
  const runLabel = state.kind === "ready" && state.connection.lastRun ? "Run again" : "Run now";

  useEffect(() => {
    if (!configured) {
      onHeaderAction(null);
      return;
    }
    onHeaderAction(
      <>
        {!scheduleOn && (
          <Button label="Enable schedule" variant="secondary" isDisabled={busy} onClick={openSchedule} />
        )}
        <Button
          label={runLabel}
          variant="secondary"
          isLoading={action === "running"}
          isDisabled={busy}
          onClick={() => void run()}
        />
        <PageHeaderMenu
          label="Google Cloud actions"
          items={[
            ...(scheduleOn ? [
              { label: "Edit schedule", isDisabled: busy, onClick: openSchedule },
              {
                label: "Disable schedule",
                isDisabled: busy,
                onClick: () => void changeSchedule({ intervalHours, enabled: false }, false),
              },
              { type: "divider" as const },
            ] : []),
            { label: "Open Setup check", href: views["setup-check"].href },
            { label: "Manage connectors", href: views.connectors.href },
          ]}
        />
      </>,
    );
  }, [configured, scheduleOn, busy, action, runLabel, intervalHours, openSchedule, run, changeSchedule, onHeaderAction]);

  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  if (state.kind === "loading") return <WorkspacePending view="google-cloud" />;
  if (state.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load Google Cloud</Heading>}
        description="The connection could not be read. Try again."
        endContent={<Button label="Retry" onClick={() => void refresh()} />}
      />
    );
  }
  const { connection } = state;
  if (!connection.configured) {
    return (
      <NotSetUp
        capability="Google Cloud"
        labelledBy={headingId}
        consequence={CONSEQUENCE}
        access={access}
      />
    );
  }

  return (
    <VStack gap={6}>
      <PageHeaderStatus><ConnectorHealthText state={connection.health} /></PageHeaderStatus>
      <PageNotice
        refreshFailed={state.refreshFailed}
        loadedAt={state.loadedAt}
        verification={verification}
        lastRun={connection.lastRun}
        onRetry={() => void refresh()}
      />
      <Panel>
        <ConnectionFacts>
          <MetadataListItem label="Projects">
            <VStack gap={0.5}>
              <Text>{scopeText(connection)}</Text>
              {connection.scopeKind === "organization" && connection.scope[0] && (
                <Text type="supporting" className="oc-machine-text">{connection.scope[0]}</Text>
              )}
            </VStack>
          </MetadataListItem>
          <MetadataListItem label="Schedule">
            {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
          </MetadataListItem>
          <MetadataListItem label="Latest run"><LastRun connection={connection} /></MetadataListItem>
          <MetadataListItem label="Next run">
            {schedule?.enabled && schedule.nextRunAt
              ? <DateText value={schedule.nextRunAt} withTime />
              : "Not scheduled"}
          </MetadataListItem>
          <MetadataListItem label="Service account">
            {connection.serviceAccount
              ? <Text className="oc-machine-text">{connection.serviceAccount}</Text>
              : "Key file on the server"}
          </MetadataListItem>
        </ConnectionFacts>
      </Panel>

      <Region
        title="Tests"
        meta={connection.lastRun?.finishedAt
          ? <>Last run <DateText value={connection.lastRun.finishedAt} withTime /></>
          : undefined}
        description="Each test also appears in Tests, with its controls and requirements."
      >
        <TestsSummaryTable tests={connection.tests} projects={connection.projects} narrow={narrow} />
      </Region>

      <Region
        title="Projects"
        meta={connection.projects.length === 1 ? "1 project" : `${connection.projects.length} projects`}
      >
        {connection.projects.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No results yet"
            description="Choose Run now to read every project."
          />
        ) : (
          <VStack gap={5}>
            {connection.projects.map((project) => (
              <ProjectResults key={project.projectId} project={project} tests={connection.tests} narrow={narrow} />
            ))}
          </VStack>
        )}
      </Region>

      <ActionRegion
        title="Access"
        description="A read-only service account reads each project. Verify connection checks that every project grants the permissions the tests need."
        actions={(
          <Button
            label="Verify connection"
            variant="secondary"
            isLoading={action === "verifying"}
            isDisabled={busy}
            onClick={() => void verify()}
          />
        )}
      >
        <Panel>
          <ConnectionFacts>
            <MetadataListItem label="Service account">
              {connection.serviceAccount
                ? <Text className="oc-machine-text">{connection.serviceAccount}</Text>
                : "Key file on the server"}
            </MetadataListItem>
            {connection.credentialSource && (
              <MetadataListItem label="Credential">
                {CREDENTIAL_LABELS[connection.credentialSource]}
              </MetadataListItem>
            )}
          </ConnectionFacts>
        </Panel>
        {verification && <VerificationAccess verification={verification} />}
      </ActionRegion>

      {editingSchedule && (
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={action === "schedule"}
          error={scheduleError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => void changeSchedule({ intervalHours: hours, enabled: true }, true).then((saved) => saved && setEditingSchedule(false))}
          onClose={() => setEditingSchedule(false)}
        />
      )}
    </VStack>
  );
}
