import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import { ConnectorFindingScope } from "../connectors/rowFindings";
import { ConnectorTestsTable, type ConnectorTestRow } from "../connectors/ConnectorTestsTable";
import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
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
  ContentStack,
  DividerRows,
  EmptyState,
  Facts,
  MachineText,
  PageFailure,
  Region,
  TightStack,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { type CheckResult } from "../ui/status/CheckResultBadge";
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
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const consequenceText = () => connectorText("providers.googleCloud.googleCloudTestsCannotRunUntilAnAdministrator");
const scheduleSubtitleText = () => connectorText("providers.googleCloud.eachScheduledRunReadsEveryProjectWithThe");

function projectTest(test: Connection["tests"][number], project: GoogleCloudProject): ConnectorTestRow {
  const result = project.tests.find((item) => item.ruleId === test.ruleId);
  return {
    ruleId: test.ruleId,
    title: test.title,
    result: result?.result ?? "not_run",
    checkedAt: result?.checkedAt ?? null,
    checkId: result?.checkId ?? null,
    coverage: result?.coverage === "partial" ? "partial" : null,
    coverageReasons: result?.coverageReasons,
  };
}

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

function summarizeTest(test: Connection["tests"][number], projects: readonly GoogleCloudProject[]): ConnectorTestRow {
  if (projects.length === 1) return projectTest(test, projects[0]!);
  const { ruleId, title } = test;
  const results = projects
    .map((project) => project.tests.find((item) => item.ruleId === ruleId))
    .filter((item): item is GoogleCloudTestResult => item !== undefined);
  if (results.length === 0) {
    return { ruleId, title, result: "not_run", checkId: null, checkedAt: null };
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
  const parts: string[] = [];
  if (failed > 0) parts.push(connectorText("providers.common.failed2", { v0: failed }));
  if (insufficient > 0) parts.push(connectorText("providers.common.insufficient", { v0: insufficient }));
  if (passed > 0) parts.push(connectorText("providers.common.passed2", { v0: passed }));
  const notRun = projects.length - results.length;
  if (notRun > 0) parts.push(connectorText("providers.googleCloud.notRun", { v0: notRun }));
  const checkedAt = results.map((item) => item.checkedAt).sort().at(-1) ?? null;
  // A rollup has no single check. Each project links its own result below.
  return { ruleId, title, result: outcome, facts: parts, checkedAt, checkId: null };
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

function ProjectResults({
  project,
  tests,
}: {
  project: GoogleCloudProject;
  tests: Connection["tests"];
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Region
      level={3}
      title={project.projectName}
      meta={<MachineText>{project.projectId}</MachineText>}
    >
      <ConnectorTestsTable
        detailColumn="result"
        checkAction="date"
        label={t("providers.googleCloud.googleCloudTestsFor", { v0: project.projectName })}
        rows={tests.map((test) => projectTest(test, project))}
        running={false}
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
      <ConnectorScreen
        provider="google_cloud"
        failure={{
          title: t("providers.googleCloud.couldNotLoadGoogleCloud"),
          description: t("providers.googleCloud.theConnectionCouldNotBeReadTryAgain"),
          onRetry: () => void refresh(),
        }}
      />
    );
  }
  const { connection } = state;
  if (!connection.configured) {
    return (
      <ConnectorScreen
        provider="google_cloud"
        setup={{ access, consequence: consequenceText() }}
      />
    );
  }

  const schedule = connection.schedule;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const busy = action !== "idle";
  const disconnected = connection.disconnected;
  const runLabel = connection.lastRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const headerActions: ConnectorActions = {
    label: t("providers.googleCloud.googleCloudActions"),
    primary: {
      label: runLabel,
      loading: action === "running",
      disabled: busy || disconnected,
      start: () => void run(),
    },
    schedule: {
      enabled: scheduleOn,
      editDisabled: busy || disconnected,
      disableDisabled: busy,
      edit: openSchedule,
      disable: () => void changeSchedule({ intervalHours, enabled: false }, false),
    },
    items: [
      ...credentials.items,
      ...removal.items(disconnected, true),
    ],
  };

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
    <ConnectorScreen
      provider="google_cloud"
      health={disconnected ? "not_configured" : connection.health}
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
      <ConnectorFindingScope rows={connection.projects.flatMap((project) => project.tests)}>
        <ConnectorTestsRegion
          meta={connection.lastRun && !connection.lastRun.finishedAt
            ? <LifecycleText kind="connector_run" state="running" />
            : undefined}
          description={t("providers.googleCloud.eachTestAlsoAppearsInTestsWithIts")}
        >
          <ConnectorTestsTable
            detailColumn="result"
            checkAction="date"
            label={t("providers.googleCloud.googleCloudTests")}
            rows={connection.tests.map((test) => summarizeTest(test, connection.projects))}
            running={false}
          />
        </ConnectorTestsRegion>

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
      </ConnectorFindingScope>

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
    </ConnectorScreen>
  );
}
