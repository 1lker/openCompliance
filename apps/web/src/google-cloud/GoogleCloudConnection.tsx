import { ConnectorFindingScope } from "../connectors/rowFindings";
import type { ConnectorTestRow } from "../connectors/connectorTestRow";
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
  Facts,
  MachineText,
  PageFailure,
  Region,
  TightStack,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { serverHealthHref } from "../settings/links";
import { views } from "../workspace-nav";
import type {
  GoogleCloudConnection as Connection,
  GoogleCloudProject,
  GoogleCloudVerification,
} from "./transport";
import { useGoogleCloudConnection } from "./useGoogleCloudConnection";
import { TextLink } from "../ui/layout/TextLink";
import { ConnectorTestList } from "../connectors/ConnectorResults";
import { summarizeTargets } from "../connectors/targetResults";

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

/**
 * Every project to read; a configured one that was never read has its ID for a name and no tests. An organization's
 * projects are the ones its last complete walk listed and a run recorded: the server names no others.
 */
function configuredProjects(connection: Connection): GoogleCloudProject[] {
  if (connection.scopeKind !== "projects") return connection.projects;
  const read = new Set(connection.projects.map((project) => project.projectId));
  return [
    ...connection.projects,
    ...connection.scope.filter((id) => !read.has(id)).map((id) => ({ projectId: id, projectName: id, tests: [] })),
  ];
}

/** One project's own results; with several, each test's worst one. */
function summarizeTest(test: Connection["tests"][number], projects: readonly GoogleCloudProject[]): ConnectorTestRow {
  if (projects.length === 1) return projectTest(test, projects[0]!);
  return summarizeTargets(test, projects.flatMap((project) => project.tests.filter((item) => item.ruleId === test.ruleId)), projects.length);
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
  onRetry,
}: {
  refreshFailed: boolean;
  disconnected: boolean;
  loadedAt: string;
  verification: GoogleCloudVerification | null;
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
  // The page's opening sentence says that nothing is read any more.
  if (disconnected) return null;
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
      meta={project.projectName !== project.projectId && <MachineText>{project.projectId}</MachineText>}
    >
      {project.tests.length > 0 ? (
        <ConnectorTestList
          label={t("providers.googleCloud.googleCloudTestsFor", { v0: project.projectName })}
          rows={tests.map((test) => projectTest(test, project))}
        />
      ) : <Text as="p" color="secondary">{t("providers.common.notRunYet")}</Text>}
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

  const projects = configuredProjects(connection);
  const schedule = connection.schedule;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const busy = action !== "idle";
  const disconnected = connection.disconnected;
  const runLabel = connection.lastRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const headerActions: ConnectorActions = {
    label: t("providers.googleCloud.googleCloudActions"),
    // Google Cloud is connected again from the list of connectors.
    primary: disconnected ? { label: t("providers.common.openConnectors"), href: views.connectors.href } : {
      label: runLabel,
      loading: action === "running",
      disabled: busy,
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
          <Text>{connection.scopeKind === "projects" && connection.scope.length === 1 && connection.projects[0]?.projectName || scopeText(connection)}</Text>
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
          onRetry={() => void refresh()}
        />
      )}
      facts={facts}
      overlays={<>{overlays}{removal.dialog}{credentials.isOpen && <ConnectorConnect provider="google_cloud" access={access} onReplacementClose={credentials.close} />}</>}
      results={{
        rows: connection.tests.map((test) => summarizeTest(test, projects)),
        connection: {
          disconnected,
          running: connection.lastRun !== null && connection.lastRun.finishedAt === null,
          nextRunAt: schedule?.enabled ? schedule.nextRunAt ?? null : null,
          latestRun: null,
        },
        gap: connection.lastRun?.finishedAt && !connection.lastRun.complete
          ? t("providers.googleCloud.notEveryProjectOrTestCouldBeRead") : null,
      }}
    >
      {connection.projects.length > 0 && projects.length > 1 && <ConnectorFindingScope rows={connection.projects.flatMap((project) => project.tests)}>
        <Region
          title={t("providers.googleCloud.projects2")}
          meta={t("providers.googleCloud.projectsCount", { count: projects.length, amount: connectorCount(projects.length) })}
        >
          <ContentStack>
            {projects.map((project) => (
              <ProjectResults key={project.projectId} project={project} tests={connection.tests} />
            ))}
          </ContentStack>
        </Region>
      </ConnectorFindingScope>}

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
