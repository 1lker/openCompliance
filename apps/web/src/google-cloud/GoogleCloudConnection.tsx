import { ConnectorFindingScope } from "../connectors/rowFindings";
import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { providerDisplay } from "../connectors/providerDisplay";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { isAuthError, type ApiError } from "../shared/apiError";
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
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { serverHealthHref } from "../settings/links";
import { leftOutProjectCount } from "./exclusions";
import LeaveOutDrawer from "./LeaveOutDrawer";
import LeftOutRegion from "./LeftOutRegion";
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
const scheduleSubtitleText = (isPartLeftOut: boolean) => connectorText(isPartLeftOut
  ? "providers.googleCloud.leftOut.scheduleHint" : "providers.googleCloud.eachScheduledRunReadsEveryProjectWithThe");

/** A project's own result of a test; one that no longer counts keeps its day and its check. */
function projectTest(test: Connection["tests"][number], project: GoogleCloudProject): ConnectorTestRow {
  const result = project.tests.find((item) => item.ruleId === test.ruleId);
  const counted = result?.lapsed ? undefined : result;
  return {
    ruleId: test.ruleId,
    title: test.title,
    result: counted?.result ?? "not_run",
    isLapsed: result?.lapsed,
    checkedAt: result?.checkedAt ?? null,
    checkId: result?.checkId ?? null,
    coverage: counted?.coverage === "partial" ? "partial" : null,
    coverageReasons: counted?.coverageReasons,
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
  if (connection.scopeKind === "organization") {
    if (connection.leftOut.length === 0) return connectorText("providers.googleCloud.everyProjectInTheOrganization");
    const count = leftOutProjectCount(connection.leftOut);
    return count === null ? connectorText("providers.googleCloud.leftOut.scopeRest")
      : connectorText("providers.googleCloud.leftOut.scope", { count, amount: connectorCount(count) });
  }
  return connectorText("providers.googleCloud.projectsCount", { count: connection.scope.length, amount: connectorCount(connection.scope.length) });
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
          rows={tests.map((test) => ({ ...projectTest(test, project), targetId: project.projectId }))}
        />
      ) : <Text as="p" color="secondary">{t("providers.common.notRunYet")}</Text>}
    </Region>
  );
}

function VerificationAccess({ verification, isPartLeftOut }: { verification: GoogleCloudVerification; isPartLeftOut: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  if (verification.credential !== "accepted") return null;
  const missing = verification.projects.filter((project) => !project.reachable || project.missingPermissions.length > 0);
  if (missing.length === 0 && verification.projectsComplete) {
    return <Text color="secondary">{t(isPartLeftOut
      ? "providers.googleCloud.leftOut.permissionsGranted" : "providers.googleCloud.everyProjectGrantsEachPermissionTheTestsNeed")}</Text>;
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

const LABEL = providerDisplay.google_cloud.label;

export default function GoogleCloudConnection({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const removal = useConnectionRemoval(access, "google_cloud");
  const { t } = useTranslation("evidence-connectors");
  const { t: tCommon } = useTranslation("workspace-admin");
  const { state, action, verification, scheduleError, refresh, verify, run, changeSchedule, readResourceAgain, show } =
    useGoogleCloudConnection(access, onAccessChange);
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [leavingOut, setLeavingOut] = useState(false);
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const connect = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "google_cloud", connected),
    onSuccess: (_, connected) => {
      setConfirmingDisconnect(false);
      toast.done(tCommon(connected ? "connections.reconnected" : "connections.disconnectedMessage", { label: LABEL }));
      refresh();
    },
    onError: (error, connected) => {
      if (connected && !isAuthError(error)) toast.failed(tCommon("connections.reconnectFailed", { label: LABEL }));
    },
  });

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setEditingSchedule(true);
  }, [toast]);

  const openLeaveOut = useCallback(() => {
    toast.clearFailures();
    setLeavingOut(true);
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

  const { projects, leftOut } = connection;
  const isOrganization = connection.scopeKind === "organization";
  const isPartLeftOut = leftOut.length > 0;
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
    beforeSchedule: isOrganization && !disconnected
      ? [{ label: t("providers.googleCloud.leftOut.action"), onClick: openLeaveOut }, { type: "divider" }] : [],
    items: credentials.items,
    lifecycle: {
      disconnected,
      busy: connect.isPending,
      reconnect: () => connect.mutate(true),
      confirmDisconnect: () => {
        connect.reset();
        setConfirmingDisconnect(true);
      },
      removal: removal.items(disconnected),
    },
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
    <>
      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={tCommon("connections.confirmDisconnect", { label: LABEL })}
          description={tCommon("connections.disconnectHint")}
          actionLabel={tCommon("connections.disconnect")}
          isBusy={connect.isPending}
          error={connect.error && !isAuthError(connect.error) ? tCommon("connections.disconnectFailed", { label: LABEL }) : undefined}
          onConfirm={() => connect.mutate(false)}
        />
      </OverlayPresence>
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={action === "schedule"}
          error={scheduleError}
          subtitle={scheduleSubtitleText(isPartLeftOut)}
          onSave={(hours) => void changeSchedule({ intervalHours: hours, enabled: true }, true).then((saved) => saved && setEditingSchedule(false))}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>
      <OverlayPresence value={leavingOut}>
        <LeaveOutDrawer
          access={access}
          standing={leftOut.length}
          onClose={() => setLeavingOut(false)}
          onLeftOut={(saved) => {
            show(saved);
            setLeavingOut(false);
            toast.done(t("providers.googleCloud.leftOut.done"));
          }}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>
    </>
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
      overlays={<>{overlays}{removal.dialog}{credentials.dialog}</>}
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
      {projects.length > 1 && projects.some((project) => project.tests.length > 0) && <ConnectorFindingScope rows={projects.flatMap((project) => project.tests)}>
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

      {isOrganization && (
        <LeftOutRegion
          leftOut={leftOut}
          disconnected={disconnected}
          busy={busy}
          onLeaveOut={openLeaveOut}
          onReadAgain={readResourceAgain}
        />
      )}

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
        {verification && <VerificationAccess verification={verification} isPartLeftOut={isPartLeftOut} />}
      </Region>
    </ConnectorScreen>
  );
}
