import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { connectorText } from "../connectors/connectorText";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { CONNECTOR_RETURNS, ownReason, roleNotAllowedMessage, sessionEndedMessage } from "../connector-return/connectorReturn";
import { intervalText } from "../connectors/ScheduleDialog";
import { slackSummaryText } from "../connectors/serverText";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { DEFAULT_INTERVAL_HOURS, MAX_INTERVAL_HOURS, isInterval } from "../github-schedule/ScheduleDrawer";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { EmptyState, Facts, MachineText, PageFailure, Region, Rows } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { leaveSite } from "../ui/overlay/useHoldBack";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { type CheckResult } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { slackConnectionKeys, slackConnectionQuery } from "./queries";
import {
  disconnectSlack,
  readSlackConnection,
  runSlackTests,
  scheduleSlackTests,
  startSlackInstall,
  verifySlackConnection,
  type SlackConnection as Connection,
  type SlackSchedule,
  type SlackTestResult,
} from "./transport";
import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { useMissingInput } from "../ui/forms/useMissingInput";

const TEST_NAMES: Record<string, string> = {
  get "slack.admins-2fa-or-sso"() { return connectorText("providers.slack.ownersAndAdminsUseTwoFactorAuthentication"); },
  get "slack.all-users-2fa-or-sso"() { return connectorText("providers.slack.membersUseTwoFactorAuthentication"); },
  get "slack.owner-admin-count"() { return connectorText("providers.slack.ownersAndAdminsWithinTheLimit"); },
  get "slack.leavers-deactivated"() { return connectorText("providers.slack.accountsOfPeopleWhoLeftAreDeactivated"); },
};

const SHIPPED_TEST_IDS = Object.keys(TEST_NAMES);

const PLAN_NAMES: Record<string, string> = {
  get enterprise() { return connectorText("providers.common.enterprise"); },
  get not_enterprise() { return connectorText("providers.slack.freeProOrBusiness"); },
};

const returned = CONNECTOR_RETURNS.slack;

/** Why an install that came back from Slack did not connect, by the reason the server names. */
const INSTALL_ERRORS: Record<string, string> = {
  get slack_install_cancelled() { return connectorText("providers.slack.slackInstallCancelled"); },
  get invalid_slack_connection() { return connectorText("providers.slack.slackInstallExpiredConnectAgain"); },
  get slack_team_mismatch() { return connectorText("providers.slack.slackInstalledInAnotherWorkspaceItsTokenWas"); },
  get slack_exchange_failed() { return connectorText("providers.slack.slackDidNotFinishTheInstallConnectAgain"); },
  get slack_unavailable() { return connectorText("providers.slack.slackDidNotAnswerConnectAgain"); },
  get slack_token_refused() { return connectorText("providers.slack.slackRefusedTheInstallConnectAgain"); },
  get [returned.sessionEnded]() { return sessionEndedMessage(returned); },
  get [returned.roleNotAllowed]() { return roleNotAllowedMessage(returned); },
  get slack_origin_refused() { return connectorText("providers.slack.slackCouldNotBeConnectedFromThatPage"); },
};
const installFailedText = () => connectorText("providers.slack.slackNotConnectedConnectAgain");

const intervalRuleText = () => connectorText("providers.slack.enterAWholeNumberOfHoursFrom12", { v0: MAX_INTERVAL_HOURS });
const limitRuleText = () => connectorText("providers.slack.leaveEmptyOrEnterAWholeNumberOf");

type Busy = "" | "connect" | "schedule" | "verify" | "run" | "disconnect";

/** What the drawer does: connect (or reconnect through the Enterprise install), or edit the schedule. */
type DrawerMode = "connect" | "reconnect" | "schedule";

type TestRow = {
  ruleId: string;
  title: string;
  result: SlackTestResult | null;
};

function ScheduleForm({ connection, enterpriseOffered, mode, busy, error, onClose, onSave }: {
  connection: Connection["connection"];
  /** The server accepts the Enterprise organization, so an org-level install can succeed. */
  enterpriseOffered: boolean;
  mode: DrawerMode | null;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSave: (schedule: SlackSchedule) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const isOpen = mode !== null;
  const installing = mode !== "schedule";
  const [interval, setInterval] = useState("");
  const [limit, setLimit] = useState("");
  const [enterprise, setEnterprise] = useState(false);
  const [ssoEnforcesMfa, setSsoEnforcesMfa] = useState(false);
  const [ssoNotUsed, setSsoNotUsed] = useState(false);
  const opened = {
    interval: String(connection?.intervalHours ?? DEFAULT_INTERVAL_HOURS),
    limit: connection?.maxOwnersAndAdmins == null ? "" : String(connection.maxOwnersAndAdmins),
    enterprise: enterpriseOffered && (mode === "reconnect" || (connection?.enterpriseInstall ?? false)),
    ssoEnforcesMfa: connection?.ssoEnforcesMfa ?? false,
    ssoNotUsed: connection?.ssoNotUsed ?? false,
  };
  useEffect(() => {
    if (!isOpen) return;
    setInterval(opened.interval);
    setLimit(opened.limit);
    setEnterprise(opened.enterprise);
    setSsoEnforcesMfa(opened.ssoEnforcesMfa);
    setSsoNotUsed(opened.ssoNotUsed);
  }, [isOpen, mode, connection, enterpriseOffered]);
  const enterprisePath = installing ? enterprise : (connection?.enterpriseInstall ?? false);
  // Slack shows SSO sign-in on the Enterprise plan only, so the confirmation is for the others.
  const noSsoOffered = !enterprisePath && connection?.plan !== "enterprise";
  const hours = Number(interval.trim());
  const intervalValid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const limitValid = limit.trim() === "" || /^[0-9]+$/.test(limit.trim());
  const { showMissing, missingStatus } = useMissingInput(!intervalValid ? ["interval", intervalRuleText()] : !limitValid ? ["limit", limitRuleText()] : null, isOpen);
  return (
    <FormDrawer
      isOpen={isOpen}
      title={mode === "schedule" ? t("providers.common.editSchedule") : mode === "reconnect" ? t("providers.slack.reconnectSlack") : t("providers.slack.connectSlack")}
      onClose={onClose}
      isSubmitting={busy}
      submitLabel={installing ? t("providers.slack.continueToSlack") : t("providers.slack.saveSchedule")}
      isDirty={interval !== opened.interval || limit !== opened.limit || enterprise !== opened.enterprise
        || ssoEnforcesMfa !== opened.ssoEnforcesMfa || ssoNotUsed !== opened.ssoNotUsed}
      onMissing={showMissing}
      error={error || undefined}
      onSubmit={() => {
        if (busy) return;
        onSave({
          intervalHours: hours,
          maxOwnersAndAdmins: limit.trim() === "" ? null : Number(limit.trim()),
          enterpriseInstall: installing ? enterpriseOffered && enterprise : undefined,
          ssoEnforcesMfa: enterprisePath && ssoEnforcesMfa,
          ssoNotUsed: noSsoOffered && ssoNotUsed,
        });
      }}
    >
      <FormSection title={t("providers.common.connection")} description={t("providers.slack.theTestsReadTheMemberListOnlySlack")}>
      <TextInput
        label={t("providers.slack.runEveryHours")} status={missingStatus("interval")}
        type="text"
        inputMode="numeric"
        labelTooltip={intervalRuleText()}
        value={interval}
        onChange={setInterval}
      />
      <TextInput
        label={t("providers.slack.mostOwnersAndAdmins")} status={missingStatus("limit")}
        type="text"
        inputMode="numeric"
        labelTooltip={t("providers.slack.withoutALimitTheCountTestRecordsInsufficient")}
        value={limit}
        onChange={setLimit}
      />
      {installing && enterpriseOffered && (
        <CheckboxInput
          label={t("providers.slack.enterpriseOrganization")}
          description={t("providers.slack.installTheAppOnTheWholeOrganizationAs")}
          value={enterprise}
          onChange={setEnterprise}
          isDisabled={busy}
        />
      )}
      {enterprisePath && (
        <CheckboxInput
          label={t("providers.slack.ourIdentityProviderEnforcesMFA")}
          description={t("providers.slack.membersWhoSignInThroughSSOThenCount")}
          value={ssoEnforcesMfa}
          onChange={setSsoEnforcesMfa}
          isDisabled={busy}
        />
      )}
      {noSsoOffered && (
        <CheckboxInput
          label={t("providers.slack.noSSOInThisWorkspace")}
          description={t("providers.slack.noSSOThenTwoFactorOffFails")}
          value={ssoNotUsed}
          onChange={setSsoNotUsed}
          isDisabled={busy}
        />
      )}
      </FormSection>
    </FormDrawer>
  );
}

function buildTestRows(results: readonly SlackTestResult[]): TestRow[] {
  const byId = new Map(results.map((result) => [result.ruleId, result]));
  const ids = [...new Set([...SHIPPED_TEST_IDS, ...results.map((result) => result.ruleId)])];
  return ids.map((ruleId) => ({
    ruleId,
    title: TEST_NAMES[ruleId] ?? ruleId,
    result: byId.get(ruleId) ?? null,
  }));
}

function slackTestRows(results: readonly SlackTestResult[], finishedAt: string | null): ConnectorTestRow[] {
  return buildTestRows(results).map(({ ruleId, title, result }) => ({
    ruleId, title,
    result: (result?.outcome ?? "not_run") as CheckResult,
    checkedAt: result ? finishedAt : null,
    checkId: result?.checkId ?? null,
    summary: result ? slackSummaryText(result.description) : undefined,
  }));
}

/** What each action says when it succeeds, and when it fails in place. */
const OUTCOMES: Record<Exclude<Busy, "">, { done: string; failed: string }> = {
  connect: { get done() { return connectorText("providers.slack.slackConnected"); }, get failed() { return connectorText("providers.slack.slackNotConnectedTryAgain"); } },
  schedule: { get done() { return connectorText("providers.common.scheduleSaved"); }, get failed() { return connectorText("providers.slack.scheduleNotSavedTryAgain"); } },
  verify: { get done() { return connectorText("providers.slack.slackConnectionVerified"); }, get failed() { return connectorText("providers.slack.slackConnectionNotVerifiedTryAgain"); } },
  run: { get done() { return connectorText("providers.slack.slackTestsRan"); }, get failed() { return connectorText("providers.slack.slackTestsDidNotRunTryAgain"); } },
  disconnect: { get done() { return connectorText("providers.slack.slackDisconnected"); }, get failed() { return connectorText("providers.slack.slackNotDisconnectedTryAgain"); } },
};

/** The Slack connection: its state, team and plan, and the latest result of each Slack test. */
export default function SlackConnection({ access, installError, onInstallErrorShown }: {
  access: WorkspaceAccess;
  /** Why the install that just came back from Slack did not connect, if it did not. */
  installError?: string | null;
  onInstallErrorShown?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const key = slackConnectionKeys.connection(access);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const read = useQuery(slackConnectionQuery(access));
  const connection = read.data ?? null;
  const failed = read.isError && !read.data;
  const [drawerError, setDrawerError] = useState("");
  const [drawer, setDrawer] = useState<DrawerMode | null>(null);
  const [confirming, setConfirming] = useState(false);
  const removal = useConnectionRemoval(access, "slack");
  const connectsNow = Boolean(connection?.connection);
  // Slack's token belongs to the connection: a connected workspace uses the new credentials once it is connected again.
  const credentials = useCredentialChange(access, "slack", connectsNow, () => {
    if (connectsNow) setDrawer("reconnect");
  });

  useEffect(() => {
    if (!installError) return;
    toast.failed(ownReason(INSTALL_ERRORS, installError) ?? installFailedText());
    onInstallErrorShown?.();
  }, [installError, onInstallErrorShown, toast]);

  const mutation = useMutation({
    mutationFn: ({ action }: { kind: Busy; action: () => Promise<Connection | void> }) => action(),
    onMutate: () => setDrawerError(""),
    onSuccess: (next, { kind }) => {
      if (next) queryClient.setQueryData(key, next);
      if (kind !== "" && next) toast.done(OUTCOMES[kind].done);
    },
    onError: (_, { kind }) => {
      if (kind === "") return;
      // A form shows its own failure; an in-place action reports it in a toast, once.
      if (kind === "connect" || kind === "schedule") setDrawerError(OUTCOMES[kind].failed);
      else toast.failed(OUTCOMES[kind].failed);
    },
  });
  const busy: Busy = mutation.isPending ? mutation.variables.kind : "";
  const { mutateAsync, mutate } = mutation;
  const act = async (kind: Busy, action: () => Promise<Connection | void>) => {
    try {
      await mutateAsync({ kind, action });
      return true;
    } catch {
      return false;
    }
  };

  if (connection === null && !failed) return <WorkspacePending view="slack" />;
  if (connection === null) {
    return (
      <ConnectorScreen
        provider="slack"
        failure={{
          title: t("providers.slack.couldNotLoadSlack"),
          description: t("providers.slack.theConnectionCouldNotBeReadTryAgain"),
          onRetry: () => void read.refetch(),
        }}
      />
    );
  }
  const refreshNotice = read.isError ? (
    <PageFailure
      kind="refresh"
      title={t("providers.slack.couldNotRefreshSlack")}
      loadedAt={read.dataUpdatedAt > 0 ? read.dataUpdatedAt : undefined}
      onRetry={() => void read.refetch()}
    />
  ) : undefined;
  if (!connection.configured) {
    return (
      <ConnectorScreen
        provider="slack"
        notice={refreshNotice}
        setup={{ access, consequence: t("providers.slack.slackTestsCannotRunUntilTheServerHas") }}
      />
    );
  }

  const connected = connection.connection ?? null;
  const hasLatestRun = connection.latestRun !== null && connection.latestRun !== undefined;
  const runLabel = hasLatestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");
  const headerActions: ConnectorActions = {
    label: t("providers.slack.slackConnectionActions"),
    primary: connected ? {
      label: runLabel,
      loading: busy === "run",
      disabled: busy !== "",
      start: () => { mutate({ kind: "run", action: runSlackTests }); },
    } : {
      label: t("providers.slack.connectSlack"),
      disabled: busy !== "",
      start: () => { setDrawerError(""); setDrawer("connect"); },
    },
    items: connected ? [
      { label: t("providers.common.verifyConnection"), isDisabled: busy !== "", onClick: () => { mutate({ kind: "verify", action: verifySlackConnection }); } },
      { label: t("providers.common.editSchedule"), isDisabled: busy !== "", onClick: () => { setDrawerError(""); setDrawer("schedule"); } },
      { type: "divider" as const },
      ...(credentials.items ?? []),
      { type: "divider" as const },
      { label: t("providers.common.disconnect"), variant: "destructive" as const, isDisabled: busy !== "", onClick: () => setConfirming(true) },
    ] : [
      ...(credentials.items ?? []),
      // A connected workspace is disconnected first, which withdraws its token in Slack.
      ...(removal.items(false, true) ?? []),
    ],
  };

  const save = (schedule: SlackSchedule) => {
    if (drawer === "schedule") {
      void act("schedule", () => scheduleSlackTests(schedule)).then((done) => done && setDrawer(null));
      return;
    }
    void act("connect", async () => {
      const started = await startSlackInstall(schedule);
      const { authorizationUrl } = started;
      if (authorizationUrl) {
        leaveSite(() => window.location.assign(authorizationUrl));
        return;
      }
      setDrawer(null);
      return readSlackConnection();
    });
  };

  const results = connection.latestRun?.checks ?? [];
  const enterpriseOffered = connection.enterpriseInstallOffered;
  const scopes = connected
    ? [...new Set([...connection.requiredScopes, ...connected.grantedScopes, ...connected.missingScopes])]
    : connection.requiredScopes;
  const missingSet = new Set(connected?.missingScopes ?? []);

  const notice = refreshNotice ?? (connected && connection.health === "revoked" ? (
    <Banner
      status="error"
      role="alert"
      title={t("providers.slack.slackRefusedTheToken")}
      description={t("providers.slack.nothingWasReadDisconnectAndConnectAgain")}
    />
  ) : connected?.enterpriseScopeMissing && enterpriseOffered ? (
    <Banner
      status="warning"
      title={t("providers.slack.reconnectThroughTheEnterpriseInstall")}
      description={t("providers.slack.thisWorkspaceBelongsToAnEnterpriseOrganizationBut")}
      endContent={(
        <Button
          label={t("providers.common.reconnect")}
          variant="secondary"
          isDisabled={busy !== ""}
          onClick={() => setDrawer("reconnect")}
        />
      )}
    />
  ) : connected && connected.missingScopes.length > 0 ? (
    <Banner
      status="warning"
      role="status"
      title={t("providers.slack.slackDidNotGrant", { v0: connected.missingScopes.join(", ") })}
      description={t("providers.slack.testsThatNeedMissingScopesRecordInsufficientEvidence")}
    />
  ) : connected && connection.health === "degraded" ? (
    <Banner
      status="warning"
      role="status"
      title={t("providers.slack.slackCouldNotBeReadInFull")}
      description={t("providers.slack.testsNotReadRecordInsufficientEvidence")}
    />
  ) : undefined);

  const facts = connected ? (
    <Facts placement="page">
      <MetadataListItem label={t("providers.common.workspace")}>{connected.teamName}</MetadataListItem>
      <MetadataListItem label={t("providers.common.schedule")}>{intervalText(connected.intervalHours)}</MetadataListItem>
      <MetadataListItem label={t("providers.common.latestRun")}>
        {connection.latestRun
          ? <DateText value={connection.latestRun.finishedAt} withTime />
          : t("providers.common.noRunYet")}
      </MetadataListItem>
      <MetadataListItem label={t("providers.common.nextRun")}>
        <DateText value={connected.nextRunAt} withTime />
      </MetadataListItem>
      <MetadataListItem label={t("providers.common.plan")}>{PLAN_NAMES[connected.plan] ?? connected.plan}</MetadataListItem>
    </Facts>
  ) : undefined;

  const overlays = (
    <>
      {removal.dialog}
      {credentials.dialog}
      <ScheduleForm
        connection={connected}
        enterpriseOffered={enterpriseOffered}
        mode={drawer}
        busy={busy === "connect" || busy === "schedule"}
        error={drawerError}
        onClose={() => { setDrawer(null); setDrawerError(""); }}
        onSave={save}
      />

      <OverlayPresence value={confirming}>
        <ConfirmDialog
          onClose={() => setConfirming(false)}
          title={t("providers.common.disconnect2", { v0: connected?.teamName ?? "Slack" })}
          description={t("providers.slack.theConnectorSSlackTokenIsRevokedAnd")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={busy === "disconnect"}
          onConfirm={() => void act("disconnect", disconnectSlack).then(() => setConfirming(false))}
        />
      </OverlayPresence>
    </>
  );

  return (
    <ConnectorScreen
      provider="slack"
      health={connected ? connection.health : "not_configured"}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
      results={connected ? {
        rows: slackTestRows(results, connection.latestRun?.finishedAt ?? null),
        connection: { disconnected: false, running: busy === "run", nextRunAt: connected.nextRunAt, latestRun: null },
      } : undefined}
    >
      {connected?.enterpriseScopeMissing && !enterpriseOffered && (
        <NotSetUp
          capability={t("providers.slack.slackEnterpriseInstall")}
          access={access}
          headingLevel={2}
          inSetupCheck={false}
          consequence={t("providers.slack.twoFactorAndSSOStateCannotBeRead")}
        />
      )}

      {connected ? (
        <>
          {!connected.enterpriseInstall && !(connected.ssoNotUsed && connected.plan !== "enterprise") && (
            <Text as="p" color="secondary">{t("providers.slack.slackShowsSSOSignInOnlyToAn")}</Text>
          )}

          <Region
            title={t("providers.common.access")}
            description={t("providers.slack.openComplianceReadsTheMemberListOnlyAnd")}
          >
            <Facts placement="page">
              <MetadataListItem label={t("providers.slack.install")}>
                {connected.enterpriseInstall ? t("providers.slack.enterpriseOrganization") : t("providers.common.workspace")}
              </MetadataListItem>
              {connected.enterpriseInstall && (
                <MetadataListItem label={t("providers.slack.testsRead")}>
                  {t("providers.slack.singleWorkspace", { team: connected.teamName })}
                </MetadataListItem>
              )}
              <MetadataListItem label={t("providers.common.connectedBy")}>
                <Person person={connected.connectedBy} />
              </MetadataListItem>
            </Facts>
            {scopes.length > 0 && (
              <Rows aria-label={t("providers.slack.slackPermissions")}>
                {scopes.map((scope) => (
                  <ListItem
                    key={scope}
                    label={<MachineText>{scope}</MachineText>}
                    endContent={(
                      <LifecycleText
                        kind="connector_scope"
                        state={missingSet.has(scope) ? "missing" : "granted"}
                      />
                    )}
                  />
                ))}
              </Rows>
            )}
          </Region>
        </>
      ) : (
        <EmptyState
          headingLevel={2}
          variant="first-use"
          hint={t("providers.slack.connectInstallsTheReadOnlyOpenComplianceApp")}
        >
          {t("providers.slack.connectSlack")}
        </EmptyState>
      )}
    </ConnectorScreen>
  );
}
