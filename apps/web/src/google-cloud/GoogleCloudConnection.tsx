import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useState } from "react";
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
  DividerRows,
  Facts,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { serverHealthHref } from "../settings/links";
import { views } from "../workspace-nav";
import type {
  GoogleCloudConnection as Connection,
  GoogleCloudProject,
  GoogleCloudTestResult,
  GoogleCloudVerification,
} from "./transport";
import { useGoogleCloudConnection } from "./useGoogleCloudConnection";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";

const GCP_MARK = { kind: "connector", id: "google_cloud" } as const;

const CONSEQUENCE = "Google Cloud tests cannot run until an administrator connects a read-only service account for this workspace.";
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
  host_identity: "Host metadata identity",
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
      <TightStack>
        <LifecycleText kind="connector_run" state="running" />
        <Text type="supporting" color="secondary">Started <DateText value={run.startedAt} withTime /></Text>
      </TightStack>
    );
  }
  return <DateText value={run.finishedAt} withTime />;
}

/** Google service account addresses compare without case, so an impersonated identity equal to the configured one is not shown twice. */
function sameAddress(identity: string, serviceAccount: string | null) {
  return serviceAccount !== null && identity.toLowerCase() === serviceAccount.toLowerCase();
}

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function PageNotice({
  refreshFailed,
  disconnected,
  loadedAt,
  verification,
  lastRun,
  onRetry,
}: {
  refreshFailed: boolean;
  disconnected: boolean;
  loadedAt: string;
  verification: GoogleCloudVerification | null;
  lastRun: Connection["lastRun"];
  onRetry: () => void;
}) {
  if (refreshFailed) {
    return (
      <PageFailure
        kind="refresh"
        title="Google Cloud could not be refreshed"
        loadedAt={loadedAt}
        onRetry={onRetry}
      />
    );
  }
  if (disconnected) {
    return (
      <Banner
        status="warning"
        title="Google Cloud is disconnected"
        description="Scheduled runs are stopped and earlier results stay. Reconnect Google Cloud on Connectors to run the tests again."
        endContent={<Link href={views.connectors.href} hasUnderline>Open Connectors</Link>}
      />
    );
  }
  if (verification && verification.credential !== "accepted") {
    return (
      <Banner
        status="warning"
        role="status"
        title={CREDENTIAL_TITLES[verification.credential]}
        description={<><Link href={serverHealthHref} hasUnderline>Open Workspace settings</Link> to see what to fix on the server, then verify again.</>}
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
    <TightStack>
      <CheckResultBadge result={result.result} />
      {result.coverageReasons.length > 0 && (
        <Text type="supporting" color="secondary">{reasonText(result.coverageReasons)}</Text>
      )}
    </TightStack>
  );
}

function TestsSummaryTable({
  tests,
  projects,
}: {
  tests: Connection["tests"];
  projects: readonly GoogleCloudProject[];
}) {
  const rows = tests.map((test) => summarizeTest(test.ruleId, test.title, projects));
  const narrowColumns: TableColumn<SummaryRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
        <TightStack>
          <CheckResultBadge result={row.outcome} />
          {row.detail && <Text type="supporting" color="secondary">{row.detail}</Text>}
        </TightStack>
        {row.checkedAt && (
          <Text type="supporting" color="secondary"><DateText value={row.checkedAt} withTime /></Text>
        )}
      </TightStack>
    ),
  }];
  const columns: TableColumn<SummaryRow>[] = [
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
        <TightStack>
          <CheckResultBadge result={row.outcome} />
          {row.detail && <Text type="supporting" color="secondary">{row.detail}</Text>}
        </TightStack>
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
    <RegisterTable
      kind="log"
      aria-label="Google Cloud tests"
      columns={columns}
      narrowColumns={narrowColumns}
      data={rows}
      idKey="ruleId"
    />
  );
}

function ProjectResults({
  project,
  tests,
}: {
  project: GoogleCloudProject;
  tests: Connection["tests"];
}) {
  const rows: ProjectRow[] = tests.map((test) => ({
    ruleId: test.ruleId,
    title: test.title,
    result: project.tests.find((result) => result.ruleId === test.ruleId),
  }));
  const narrowColumns: TableColumn<ProjectRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
        <ResultCell result={row.result} />
        {row.result && (
          <Text type="supporting" color="secondary"><DateText value={row.result.checkedAt} withTime /></Text>
        )}
      </TightStack>
    ),
  }];
  const columns: TableColumn<ProjectRow>[] = [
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
      meta={<MachineText>{project.projectId}</MachineText>}
    >
      <RegisterTable
        kind="log"
        aria-label={`Google Cloud tests for ${project.projectName}`}
        columns={columns}
        narrowColumns={narrowColumns}
        data={rows}
        idKey="ruleId"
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
    <DividerRows aria-label="Projects with missing access">
      {missing.map((project) => (
        <TightStack key={project.projectId}>
          <Text weight="semibold">{project.projectName}</Text>
          <Text type="supporting" color="secondary">
            {project.reachable
              ? `Missing: ${project.missingPermissions.join(", ")}`
              : "Google did not answer the permission check for this project."}
          </Text>
        </TightStack>
      ))}
      {!verification.projectsComplete && (
        <Text color="secondary">Not every project in the organization could be listed.</Text>
      )}
    </DividerRows>
  );
}

export default function GoogleCloudConnection({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, action, verification, scheduleError, refresh, verify, run, changeSchedule } =
    useGoogleCloudConnection(access, onAccessChange);
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setEditingSchedule(true);
  }, [toast]);

  if (state.kind === "loading") return <WorkspacePending view="google-cloud" />;
  if (state.kind === "error") {
    return (
      <Page type="connection" mark={GCP_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load Google Cloud"
          description="The connection could not be read. Try again."
          onRetry={() => void refresh()}
        />
      </Page>
    );
  }
  const { connection } = state;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={GCP_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="google_cloud"
          labelledBy={headingId}
          consequence={CONSEQUENCE}
          access={access}
        />
      </Page>
    );
  }

  const schedule = connection.schedule;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const busy = action !== "idle";
  const disconnected = connection.disconnected;
  const runLabel = connection.lastRun ? "Run again" : "Run now";

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label="Enable schedule" variant="secondary" isDisabled={busy || disconnected} onClick={openSchedule} />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={action === "running"}
        isDisabled={busy || disconnected}
        onClick={() => void run()}
      />
      <PageHeaderMenu
        label="Google Cloud actions"
        items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: busy || disconnected, onClick: openSchedule },
            {
              label: "Disable schedule",
              isDisabled: busy,
              onClick: () => void changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          ...connectionHeaderLinks,
        ]}
      />
    </>
  );

  const facts = (
    <Facts placement="page">
      <MetadataListItem label="Projects">
        <TightStack>
          <Text>{scopeText(connection)}</Text>
          {connection.scopeKind === "organization" && connection.scope[0] && (
            <MachineText type="supporting">{connection.scope[0]}</MachineText>
          )}
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label="Schedule">
        {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
      </MetadataListItem>
      <MetadataListItem label="Latest run"><LastRun connection={connection} /></MetadataListItem>
      <MetadataListItem label="Next run">
        {schedule?.enabled && schedule.nextRunAt
          ? <DateText value={schedule.nextRunAt} withTime />
          : disconnected ? "Stopped" : "Not scheduled"}
      </MetadataListItem>
    </Facts>
  );

  const overlays = (
    <OverlayPresence value={editingSchedule}>
      <ScheduleDialog
        enabled={scheduleOn}
        intervalHours={intervalHours}
        busy={action === "schedule"}
        error={scheduleError}
        subtitle={SCHEDULE_SUBTITLE}
        onSave={(hours) => void changeSchedule({ intervalHours: hours, enabled: true }, true).then((saved) => saved && setEditingSchedule(false))}
        onClose={() => setEditingSchedule(false)}
      />
    </OverlayPresence>
  );

  return (
    <Page
      type="connection"
      mark={GCP_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={(
        <PageNotice
          refreshFailed={state.refreshFailed}
          disconnected={disconnected}
          loadedAt={state.loadedAt}
          verification={verification}
          lastRun={connection.lastRun}
          onRetry={() => void refresh()}
        />
      )}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={connection.lastRun && !connection.lastRun.finishedAt
          ? <LifecycleText kind="connector_run" state="running" />
          : undefined}
        description="Each test also appears in Tests, with its controls and requirements."
      >
        <TestsSummaryTable tests={connection.tests} projects={connection.projects} />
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
          <ContentStack>
            {connection.projects.map((project) => (
              <ProjectResults key={project.projectId} project={project} tests={connection.tests} />
            ))}
          </ContentStack>
        )}
      </Region>

      <Region
        title="Access"
        description="A read-only service account reads each project. Verify connection checks that every project grants the permissions the tests need."
        actions={(
          <Button
            label="Verify connection"
            variant="secondary"
            isLoading={action === "verifying"}
            isDisabled={busy || disconnected}
            onClick={() => void verify()}
          />
        )}
      >
        <Facts placement="page">
          <MetadataListItem label="Service account">
            {connection.serviceAccount
              ? <Identifier value={connection.serviceAccount} label="service account" isWhole />
              : connection.credentialSource === "host_identity"
                ? "Host metadata identity"
                : "Key file on the server"}
          </MetadataListItem>
          {connection.credentialSource && (
            <MetadataListItem label="Credential">
              {CREDENTIAL_LABELS[connection.credentialSource]}
            </MetadataListItem>
          )}
          {verification?.identity && !sameAddress(verification.identity, connection.serviceAccount) && (
            <MetadataListItem label="Identity used">
              <Identifier value={verification.identity} label="identity" isWhole />
            </MetadataListItem>
          )}
          {verification?.sourceIdentity && (
            <MetadataListItem label="Source identity">
              <Identifier value={verification.sourceIdentity} label="source identity" isWhole />
            </MetadataListItem>
          )}
        </Facts>
        {verification && <VerificationAccess verification={verification} />}
      </Region>
    </Page>
  );
}
