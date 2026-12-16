import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { CONNECTOR_RETURNS, ownReason, roleNotAllowedMessage, sessionEndedMessage } from "../connector-return/connectorReturn";
import { intervalText } from "../connectors/ScheduleDialog";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS, MAX_INTERVAL_HOURS, isInterval } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  EmptyState,
  Facts,
  InlineRow,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { slackConnectionKeys, slackConnectionQuery } from "./queries";
import {
  disconnectSlack, readSlackConnection, runSlackTests, scheduleSlackTests, startSlackInstall, verifySlackConnection,
  type SlackConnection as Connection, type SlackSchedule, type SlackTestResult,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const SLACK_MARK = { kind: "connector", id: "slack" } as const;

const TEST_NAMES: Record<string, string> = {
  "slack.admins-2fa-or-sso": "Owners and admins use two-factor authentication",
  "slack.all-users-2fa-or-sso": "Members use two-factor authentication",
  "slack.owner-admin-count": "Owners and admins within the limit",
  "slack.leavers-deactivated": "Accounts of people who left are deactivated",
};

const SHIPPED_TEST_IDS = Object.keys(TEST_NAMES);

const PLAN_NAMES: Record<string, string> = {
  enterprise: "Enterprise",
  not_enterprise: "Free, Pro or Business+",
};

const returned = CONNECTOR_RETURNS.slack;

/** Why an install that came back from Slack did not connect, by the reason the server names. */
const INSTALL_ERRORS: Record<string, string> = {
  slack_install_cancelled: "Slack install cancelled",
  invalid_slack_connection: "Slack install expired. Connect again",
  slack_team_mismatch: "Slack installed in another workspace. Its token was withdrawn",
  slack_exchange_failed: "Slack did not finish the install. Connect again",
  slack_unavailable: "Slack did not answer. Connect again",
  slack_token_refused: "Slack refused the install. Connect again",
  [returned.sessionEnded]: sessionEndedMessage(returned),
  [returned.roleNotAllowed]: roleNotAllowedMessage(returned),
  slack_origin_refused: "Slack could not be connected from that page. Connect again from this screen",
};
const INSTALL_FAILED = "Slack not connected. Connect again";

const INTERVAL_RULE = `Enter a whole number of hours from 1 to ${MAX_INTERVAL_HOURS}.`;
const LIMIT_RULE = "Leave empty, or enter a whole number of 0 or more.";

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
  const isOpen = mode !== null;
  const installing = mode !== "schedule";
  const [interval, setInterval] = useState("");
  const [limit, setLimit] = useState("");
  const [enterprise, setEnterprise] = useState(false);
  const [ssoEnforcesMfa, setSsoEnforcesMfa] = useState(false);
  const opened = {
    interval: String(connection?.intervalHours ?? DEFAULT_INTERVAL_HOURS),
    limit: connection?.maxOwnersAndAdmins == null ? "" : String(connection.maxOwnersAndAdmins),
    enterprise: enterpriseOffered && (mode === "reconnect" || (connection?.enterpriseInstall ?? false)),
    ssoEnforcesMfa: connection?.ssoEnforcesMfa ?? false,
  };
  useEffect(() => {
    if (!isOpen) return;
    setInterval(opened.interval);
    setLimit(opened.limit);
    setEnterprise(opened.enterprise);
    setSsoEnforcesMfa(opened.ssoEnforcesMfa);
  }, [isOpen, mode, connection, enterpriseOffered]);
  const enterprisePath = installing ? enterprise : (connection?.enterpriseInstall ?? false);
  const hours = Number(interval.trim());
  const intervalValid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const limitValid = limit.trim() === "" || /^[0-9]+$/.test(limit.trim());
  const reason = !intervalValid ? INTERVAL_RULE : !limitValid ? LIMIT_RULE : undefined;
  return (
    <FormDrawer
      isOpen={isOpen}
      title={mode === "schedule" ? "Edit schedule" : mode === "reconnect" ? "Reconnect Slack" : "Connect Slack"}
      subtitle="The tests read the member list only. Slack states no number for owners and admins, so set the limit you accept."
      onClose={onClose}
      isSubmitting={busy}
      submitLabel={installing ? "Continue to Slack" : "Save schedule"}
      isDirty={interval !== opened.interval || limit !== opened.limit || enterprise !== opened.enterprise
        || ssoEnforcesMfa !== opened.ssoEnforcesMfa}
      disabledReason={reason}
      error={error || undefined}
      onSubmit={() => {
        if (reason || busy) return;
        onSave({
          intervalHours: hours,
          maxOwnersAndAdmins: limit.trim() === "" ? null : Number(limit.trim()),
          enterpriseInstall: installing ? enterpriseOffered && enterprise : undefined,
          ssoEnforcesMfa: enterprisePath && ssoEnforcesMfa,
        });
      }}
    >
      <TextInput
        label="Run every (hours)"
        type="text"
        inputMode="numeric"
        description={INTERVAL_RULE}
        value={interval}
        onChange={setInterval}
      />
      <TextInput
        label="Most owners and admins"
        type="text"
        inputMode="numeric"
        description="Without a limit, the count test records insufficient evidence."
        value={limit}
        onChange={setLimit}
      />
      {installing && enterpriseOffered && (
        <CheckboxInput
          label="Enterprise organization"
          description="Install the app on the whole organization as an Org Owner or Admin. It also reads each member's two-factor and SSO state, so the two-factor tests can fail."
          value={enterprise}
          onChange={setEnterprise}
          isDisabled={busy}
        />
      )}
      {enterprisePath && (
        <CheckboxInput
          label="Our identity provider enforces MFA"
          description="Members who sign in through SSO then count as using two-factor authentication."
          value={ssoEnforcesMfa}
          onChange={setSsoEnforcesMfa}
          isDisabled={busy}
        />
      )}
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

function ResultsTable({
  results,
  finishedAt,
}: {
  results: readonly SlackTestResult[];
  finishedAt: string | null;
}) {
  const rows = buildTestRows(results);
  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
        {row.result && <Text color="secondary">{row.result.description}</Text>}
        <InlineRow>
          <CheckResultBadge result={(row.result?.outcome ?? "not_run") as CheckResult} />
          {row.result && finishedAt && (
            <Text type="supporting" color="secondary"><DateText value={finishedAt} withTime /></Text>
          )}
          {row.result && <ActionLink href={evidenceHref(row.result.checkId)} label="Open check" />}
        </InlineRow>
      </TightStack>
    ),
  }];
  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.result && <Text color="secondary">{row.result.description}</Text>}
        </TightStack>
      ),
    },
    {
      key: "result",
      header: "Result",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (row) => <CheckResultBadge result={(row.result?.outcome ?? "not_run") as CheckResult} />,
    },
    {
      key: "checked",
      header: "Checked",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (row) => (
        row.result && finishedAt ? (
          <TightStack>
            <DateText value={finishedAt} withTime />
            <ActionLink isFlush href={evidenceHref(row.result.checkId)} label="Open check" />
          </TightStack>
        ) : (
          <Text color="secondary">Not run yet</Text>
        )
      ),
    },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Slack tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** What each action says when it succeeds, and when it fails in place. */
const OUTCOMES: Record<Exclude<Busy, "">, { done: string; failed: string }> = {
  connect: { done: "Slack connected", failed: "Slack not connected. Try again" },
  schedule: { done: "Schedule saved", failed: "Schedule not saved. Try again" },
  verify: { done: "Slack connection verified", failed: "Slack connection not verified. Try again" },
  run: { done: "Slack tests ran", failed: "Slack tests did not run. Try again" },
  disconnect: { done: "Slack disconnected", failed: "Slack not disconnected. Try again" },
};

/** The Slack connection: its state, team and plan, and the latest result of each Slack test. */
export default function SlackConnection({ access, installError, onInstallErrorShown }: {
  access: WorkspaceAccess;
  /** Why the install that just came back from Slack did not connect, if it did not. */
  installError?: string | null;
  onInstallErrorShown?: () => void;
}) {
  const key = slackConnectionKeys.connection(access);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const headingId = useId();
  const read = useQuery(slackConnectionQuery(access));
  const connection = read.data ?? null;
  const failed = read.isError && !read.data;
  const [drawerError, setDrawerError] = useState("");
  const [drawer, setDrawer] = useState<DrawerMode | null>(null);
  const [confirming, setConfirming] = useState(false);

  useEffect(() => {
    if (!installError) return;
    toast.failed(ownReason(INSTALL_ERRORS, installError) ?? INSTALL_FAILED);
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
      <Page type="connection" mark={SLACK_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load Slack"
          description="The connection could not be read. Try again."
          onRetry={() => void read.refetch()}
        />
      </Page>
    );
  }
  const refreshNotice = read.isError ? (
    <PageFailure
      kind="refresh"
      title="Could not refresh Slack"
      loadedAt={read.dataUpdatedAt > 0 ? read.dataUpdatedAt : undefined}
      onRetry={() => void read.refetch()}
    />
  ) : undefined;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={SLACK_MARK} headingId={headingId} actions={null} notice={refreshNotice}>
        <ConnectorNotSetUp
          provider="slack"
          labelledBy={headingId}
          access={access}
          consequence="Slack tests cannot run until the server has a Slack app set up for this workspace."
        />
      </Page>
    );
  }

  const connected = connection.connection ?? null;
  const hasLatestRun = connection.latestRun !== null && connection.latestRun !== undefined;
  const runLabel = hasLatestRun ? "Run again" : "Run now";
  const headerActions = !connected ? (
    <>
      <Button
        label="Connect Slack"
        variant="primary"
        isDisabled={busy !== ""}
        onClick={() => { setDrawerError(""); setDrawer("connect"); }}
      />
      <PageHeaderMenu label="Slack connection actions" items={connectionHeaderLinks} />
    </>
  ) : (
    <>
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={busy === "run"}
        isDisabled={busy !== ""}
        onClick={() => { mutate({ kind: "run", action: runSlackTests }); }}
      />
      <PageHeaderMenu
        label="Slack connection actions"
        items={[
          { label: "Verify connection", isDisabled: busy !== "", onClick: () => { mutate({ kind: "verify", action: verifySlackConnection }); } },
          { label: "Edit schedule", isDisabled: busy !== "", onClick: () => { setDrawerError(""); setDrawer("schedule"); } },
          { type: "divider" as const },
          ...connectionHeaderLinks,
          { type: "divider" as const },
          { label: "Disconnect", variant: "destructive" as const, isDisabled: busy !== "", onClick: () => setConfirming(true) },
        ]}
      />
    </>
  );

  const save = (schedule: SlackSchedule) => {
    if (drawer === "schedule") {
      void act("schedule", () => scheduleSlackTests(schedule)).then((done) => done && setDrawer(null));
      return;
    }
    void act("connect", async () => {
      const started = await startSlackInstall(schedule);
      if (started.authorizationUrl) {
        window.location.assign(started.authorizationUrl);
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

  const notice = refreshNotice ?? (connected?.enterpriseScopeMissing && enterpriseOffered ? (
    <Banner
      status="warning"
      title="Reconnect through the Enterprise install"
      description="This workspace belongs to an Enterprise organization, but the connection cannot read two-factor and SSO state. Reconnect so the two-factor tests can fail on real facts."
      endContent={(
        <Button
          label="Reconnect"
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
      title={`Slack did not grant ${connected.missingScopes.join(", ")}`}
      description="Tests that need missing scopes record insufficient evidence until Slack grants them."
    />
  ) : undefined);

  const facts = connected ? (
    <Facts placement="page">
      <MetadataListItem label="Workspace">{connected.teamName}</MetadataListItem>
      <MetadataListItem label="Schedule">{intervalText(connected.intervalHours)}</MetadataListItem>
      <MetadataListItem label="Latest run">
        {connection.latestRun
          ? <DateText value={connection.latestRun.finishedAt} withTime />
          : "No run yet"}
      </MetadataListItem>
      <MetadataListItem label="Next run">
        <DateText value={connected.nextRunAt} withTime />
      </MetadataListItem>
      <MetadataListItem label="Plan">{PLAN_NAMES[connected.plan] ?? connected.plan}</MetadataListItem>
    </Facts>
  ) : undefined;

  const overlays = (
    <>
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
          title={`Disconnect ${connected?.teamName ?? "Slack"}?`}
          description="The connector's Slack token is revoked and deleted. Scheduled Slack tests stop until you connect again. Recorded results stay."
          actionLabel="Disconnect"
          isBusy={busy === "disconnect"}
          onConfirm={() => void act("disconnect", disconnectSlack).then(() => setConfirming(false))}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="connection"
      mark={SLACK_MARK}
      status={<ConnectorHealthText state={connected ? connection.health : "not_configured"} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      {connected?.enterpriseScopeMissing && !enterpriseOffered && (
        <NotSetUp
          capability="Slack Enterprise install"
          access={access}
          headingLevel={2}
          inSetupCheck={false}
          consequence="Two-factor and SSO state cannot be read yet, so the two-factor tests cannot fail on real facts."
        />
      )}

      {connected ? (
        <>
          <Region
            title="Tests"
            description={!connected.enterpriseInstall
              ? "Slack shows SSO sign-in only to an Enterprise organization install, so here the two-factor tests can pass or record insufficient evidence, but cannot fail."
              : undefined}
          >
            <ResultsTable
              results={results}
              finishedAt={connection.latestRun?.finishedAt ?? null}
            />
          </Region>

          <Region
            title="Access"
            description="Open Compliance reads the member list only and writes nothing to Slack."
          >
            <Facts placement="page">
              <MetadataListItem label="Install">
                {connected.enterpriseInstall ? "Enterprise organization" : "Workspace"}
              </MetadataListItem>
              {connected.enterpriseInstall && (
                <MetadataListItem label="Tests read">
                  The {connected.teamName} workspace only; other workspaces of the organization are not read
                </MetadataListItem>
              )}
              <MetadataListItem label="Connected by">
                <Person person={connected.connectedBy} />
              </MetadataListItem>
            </Facts>
            {scopes.length > 0 && (
              <Rows aria-label="Slack permissions">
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
          hint="Connect installs the read-only Open Compliance app in your Slack workspace. It reads the member list and nothing else."
        >
          Connect Slack
        </EmptyState>
      )}
    </Page>
  );
}
