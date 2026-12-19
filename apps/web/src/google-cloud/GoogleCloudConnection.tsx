import { connectorCount, connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useState } from "react";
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
  DividerRows,
  EmptyState,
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
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const GCP_MARK = { kind: "connector", id: "google_cloud" } as const;

const consequenceText = () => connectorText("providers.googleCloud.googleCloudTestsCannotRunUntilAnAdministrator");
const scheduleSubtitleText = () => connectorText("providers.googleCloud.eachScheduledRunReadsEveryProjectWithThe");

type ProjectRow = { ruleId: string; title: string; result: GoogleCloudTestResult | undefined };
type SummaryRow = {
  ruleId: string;
  title: string;
  outcome: CheckResult;
  detail: string | undefined;
  checkedAt: string | null;
};

const CREDENTIAL_TITLES: Record<Exclude<GoogleCloudVerification["credential"], "accepted">, string> = {
  get refused() { return connectorText("providers.googleCloud.googleRefusedTheCredential"); },
  get unreadable() { return connectorText("providers.googleCloud.noGoogleCredentialCouldBeReadOnThe"); },
  get unavailable() { return connectorText("providers.googleCloud.googleCouldNotBeReached"); },
};

const CREDENTIAL_LABELS: Record<NonNullable<Connection["credentialSource"]>, string> = {
  get application_default() { return connectorText("providers.googleCloud.applicationDefaultCredentials"); },
  get host_identity() { return connectorText("providers.googleCloud.hostMetadataIdentity"); },
  get key_file() { return connectorText("providers.googleCloud.keyFileOnTheServer"); },
};

function scopeText(connection: Connection) {
  if (connection.scopeKind === "organization") return connectorText("providers.googleCloud.everyProjectInTheOrganization");
  return connectorText("providers.googleCloud.projectsCount", { count: connection.scope.length, amount: connectorCount(connection.scope.length) });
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
    if (failed > 0) parts.push(connectorText("providers.common.failed2", { v0: failed }));
    if (insufficient > 0) parts.push(connectorText("providers.common.insufficient", { v0: insufficient }));
    if (passed > 0) parts.push(connectorText("providers.common.passed2", { v0: passed }));
    const notRun = projects.length - results.length;
    if (notRun > 0) parts.push(connectorText("providers.googleCloud.notRun", { v0: notRun }));
    detail = parts.join(" · ");
  } else if (results[0]!.coverageReasons.length > 0) {
    detail = reasonText(results[0]!.coverageReasons);
  }
  const checkedAt = results.map((item) => item.checkedAt).sort().at(-1) ?? null;
  return { ruleId, title, outcome, detail, checkedAt };
}

function LastRun({ connection }: { connection: Connection }) {
  const { t } = useTranslation("evidence-connectors");
  const run = connection.lastRun;
  if (!run) return <Text color="secondary">{t("providers.common.noRunYet")}</Text>;
  if (!run.finishedAt) {
    return (
      <TightStack>
        <LifecycleText kind="connector_run" state="running" />
        <Text type="supporting" color="secondary">{t("providers.common.started")} <DateText value={run.startedAt} withTime /></Text>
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
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailed) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.googleCloud.googleCloudCouldNotBeRefreshed")}
        loadedAt={loadedAt}
        onRetry={onRetry}
      />
    );
  }
  if (disconnected) {
    return (
      <Banner
        status="warning"
        title={t("providers.googleCloud.googleCloudIsDisconnected")}
        description={t("providers.googleCloud.scheduledRunsAreStoppedAndEarlierResultsStay5")}
        endContent={<ActionLink href={views.connectors.href} label={t("providers.common.openConnectors")} />}
      />
    );
  }
  if (verification && verification.credential !== "accepted") {
    return (
      <Banner
        status="warning"
        role="status"
        title={CREDENTIAL_TITLES[verification.credential]}
        description={<><Trans ns="evidence-connectors" i18nKey="providers.googleCloud.serverHealth" components={{ part0: <TextLink href={serverHealthHref}>{t("providers.googleCloud.openWorkspaceSettings")}</TextLink> }} /></>}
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
        title={t("providers.googleCloud.someProjectsAreMissingPermissions")}
        description={t("providers.googleCloud.seeAccessBelowForEachProjectThatNeeds")}
      />
    );
  }
  if (lastRun?.finishedAt && !lastRun.complete) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.googleCloud.notEveryProjectOrTestCouldBeRead")}
        description={t("providers.googleCloud.someProjectsOrTestsCouldNotBeRead")}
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
  const { t } = useTranslation("evidence-connectors");
  const rows = tests.map((test) => summarizeTest(test.ruleId, test.title, projects));
  const narrowColumns: TableColumn<SummaryRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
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
      header: t("providers.common.test"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>,
    },
    {
      key: "result",
      header: t("providers.common.result"),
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
      header: t("providers.common.checked"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => (
        row.checkedAt ? <DateText value={row.checkedAt} withTime /> : <Text color="secondary">{t("providers.common.notRunYet")}</Text>
      ),
    },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.googleCloud.googleCloudTests")}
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
  const { t } = useTranslation("evidence-connectors");
  const rows: ProjectRow[] = tests.map((test) => ({
    ruleId: test.ruleId,
    title: test.title,
    result: project.tests.find((result) => result.ruleId === test.ruleId),
  }));
  const narrowColumns: TableColumn<ProjectRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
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
      header: t("providers.common.test"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>,
    },
    {
      key: "result",
      header: t("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (row) => <ResultCell result={row.result} />,
    },
    {
      key: "checked",
      header: t("providers.common.checked"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => (
        row.result ? <DateText value={row.result.checkedAt} withTime /> : <Text color="secondary">{t("providers.common.notRunYet")}</Text>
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
        aria-label={t("providers.googleCloud.googleCloudTestsFor", { v0: project.projectName })}
        columns={columns}
        narrowColumns={narrowColumns}
        data={rows}
        idKey="ruleId"
      />
    </Region>
  );
}

function VerificationAccess({ verification }: { verification: GoogleCloudVerification }) {
  const { t } = useTranslation("evidence-connectors");
  if (verification.credential !== "accepted") return null;
  const missing = verification.projects.filter((project) => !project.reachable || project.missingPermissions.length > 0);
  if (missing.length === 0 && verification.projectsComplete) {
    return <Text color="secondary">{t("providers.googleCloud.everyProjectGrantsEachPermissionTheTestsNeed")}</Text>;
  }
  return (
    <DividerRows aria-label={t("providers.googleCloud.projectsWithMissingAccess")}>
      {missing.map((project) => (
        <TightStack key={project.projectId}>
          <Text weight="semibold">{project.projectName}</Text>
          <Text type="supporting" color="secondary">
            {project.reachable
              ? t("providers.googleCloud.missing2", { v0: project.missingPermissions.join(", ") })
              : t("providers.googleCloud.googleDidNotAnswerThePermissionCheckFor")}
          </Text>
        </TightStack>
      ))}
      {!verification.projectsComplete && (
        <Text color="secondary">{t("providers.googleCloud.notEveryProjectInTheOrganizationCouldBe")}</Text>
      )}
    </DividerRows>
  );
}

export default function GoogleCloudConnection({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const removal = useConnectionRemoval(access, "google_cloud");
  const { t } = useTranslation("evidence-connectors");
  const { state, action, verification, scheduleError, refresh, verify, run, changeSchedule } =
    useGoogleCloudConnection(access, onAccessChange);
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setEditingSchedule(true);
  }, [toast]);

  const credentials = useCredentialChange(access, "google_cloud", state.kind === "ready" && state.connection.configured && !state.connection.disconnected);
  if (state.kind === "loading") return <WorkspacePending view="google-cloud" />;
  if (state.kind === "error") {
    return (
      <Page type="connection" mark={GCP_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.googleCloud.couldNotLoadGoogleCloud")}
          description={t("providers.googleCloud.theConnectionCouldNotBeReadTryAgain")}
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
          consequence={consequenceText()}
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
  const runLabel = connection.lastRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label={t("providers.common.enableSchedule")} variant="secondary" isDisabled={busy || disconnected} onClick={openSchedule} />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={action === "running"}
        isDisabled={busy || disconnected}
        onClick={() => void run()}
      />
      <PageHeaderMenu
        label={t("providers.googleCloud.googleCloudActions")}
        items={[
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: busy || disconnected, onClick: openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: busy,
              onClick: () => void changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          ...credentials.items,
          ...removal.items(disconnected, true),
        ]}
      />
    </>
  );

  const facts = (
    <Facts placement="page">
      <MetadataListItem label={t("providers.googleCloud.projects2")}>
        <TightStack>
          <Text>{scopeText(connection)}</Text>
          {connection.scopeKind === "organization" && connection.scope[0] && (
            <MachineText type="supporting">{connection.scope[0]}</MachineText>
          )}
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label={t("providers.common.schedule")}>
        {schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off")}
      </MetadataListItem>
      <MetadataListItem label={t("providers.common.latestRun")}><LastRun connection={connection} /></MetadataListItem>
      <MetadataListItem label={t("providers.common.nextRun")}>
        {schedule?.enabled && schedule.nextRunAt
          ? <DateText value={schedule.nextRunAt} withTime />
          : disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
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
        subtitle={scheduleSubtitleText()}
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
      overlays={<>{overlays}{removal.dialog}{credentials.isOpen && <ConnectorConnect provider="google_cloud" access={access} onReplacementClose={credentials.close} />}</>}
    >
      <Region
        title={t("providers.common.tests")}
        meta={connection.lastRun && !connection.lastRun.finishedAt
          ? <LifecycleText kind="connector_run" state="running" />
          : undefined}
        description={t("providers.googleCloud.eachTestAlsoAppearsInTestsWithIts")}
      >
        <TestsSummaryTable tests={connection.tests} projects={connection.projects} />
      </Region>

      <Region
        title={t("providers.googleCloud.projects2")}
        meta={t("providers.googleCloud.projectsCount", { count: connection.projects.length, amount: connectorCount(connection.projects.length) })}
      >
        {connection.projects.length === 0 ? (
          <EmptyState variant="first-use" placement="region" hint={t("providers.googleCloud.chooseRunNowToReadEveryProject")}>
            {t("providers.common.noResultsYet")}
          </EmptyState>
        ) : (
          <ContentStack>
            {connection.projects.map((project) => (
              <ProjectResults key={project.projectId} project={project} tests={connection.tests} />
            ))}
          </ContentStack>
        )}
      </Region>

      <Region
        title={t("providers.common.access")}
        description={t("providers.googleCloud.aReadOnlyServiceAccountReadsEachProject")}
        actions={(
          <Button
            label={t("providers.common.verifyConnection")}
            variant="secondary"
            isLoading={action === "verifying"}
            isDisabled={busy || disconnected}
            onClick={() => void verify()}
          />
        )}
      >
        <Facts placement="page">
          <MetadataListItem label={t("providers.googleCloud.serviceAccount")}>
            {connection.serviceAccount
              ? <Identifier value={connection.serviceAccount} label={t("providers.googleCloud.serviceAccount2")} isWhole />
              : connection.credentialSource === "host_identity"
                ? t("providers.googleCloud.hostMetadataIdentity")
                : t("providers.googleCloud.keyFileOnTheServer")}
          </MetadataListItem>
          {connection.credentialSource && (
            <MetadataListItem label={t("providers.googleCloud.credential")}>
              {CREDENTIAL_LABELS[connection.credentialSource]}
            </MetadataListItem>
          )}
          {verification?.identity && !sameAddress(verification.identity, connection.serviceAccount) && (
            <MetadataListItem label={t("providers.common.identityUsed")}>
              <Identifier value={verification.identity} label={t("providers.common.identity")} isWhole />
            </MetadataListItem>
          )}
          {verification?.sourceIdentity && (
            <MetadataListItem label={t("providers.googleCloud.sourceIdentity")}>
              <Identifier value={verification.sourceIdentity} label={t("providers.googleCloud.sourceIdentity2")} isWhole />
            </MetadataListItem>
          )}
        </Facts>
        {verification && <VerificationAccess verification={verification} />}
      </Region>
    </Page>
  );
}
