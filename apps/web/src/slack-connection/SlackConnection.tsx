import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { CONNECTOR_RETURNS, ownReason, roleNotAllowedMessage, sessionEndedMessage } from "../connector-return/connectorReturn";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS, MAX_INTERVAL_HOURS, isInterval } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { NotSetUp } from "../ui/NotSetUp";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PageHeaderMenu, PageHeaderStatus, usePageHeadingId } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { slackConnectionKeys, slackConnectionQuery } from "./queries";
import {
  disconnectSlack, readSlackConnection, runSlackTests, scheduleSlackTests, startSlackInstall, verifySlackConnection,
  type SlackConnection as Connection, type SlackSchedule, type SlackTestResult,
} from "./transport";

const TEST_NAMES: Record<string, string> = {
  "slack.admins-2fa-or-sso": "Owners and admins use two-factor authentication",
  "slack.all-users-2fa-or-sso": "Members use two-factor authentication",
  "slack.owner-admin-count": "Owners and admins within the limit",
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
  narrow,
}: {
  results: readonly SlackTestResult[];
  finishedAt: string | null;
  narrow: boolean;
}) {
  const rows = buildTestRows(results);
  const columns: TableColumn<TestRow>[] = narrow
    ? [{
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (row) => (
        <VStack gap={1}>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {row.result && <Text type="supporting" color="secondary">{row.result.description}</Text>}
          <HStack gap={3} vAlign="center" wrap="wrap">
            <CheckResultBadge result={(row.result?.outcome ?? "not_run") as CheckResult} />
            {row.result && finishedAt && (
              <Text type="supporting" color="secondary"><DateText value={finishedAt} withTime /></Text>
            )}
            {row.result && <Link href={evidenceHref(row.result.checkId)} hasUnderline>Open check</Link>}
          </HStack>
        </VStack>
      ),
    }]
    : [
      {
        key: "test",
        header: "Test",
        width: proportional(2.4, { minWidth: 0 }),
        renderCell: (row) => (
          <VStack gap={0.5}>
            <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
            {row.result && <Text type="supporting" color="secondary">{row.result.description}</Text>}
          </VStack>
        ),
      },
      {
        key: "result",
        header: "Result",
        width: proportional(1.1, { minWidth: 0 }),
        renderCell: (row) => <CheckResultBadge result={(row.result?.outcome ?? "not_run") as CheckResult} />,
      },
      {
        key: "checked",
        header: "Checked",
        width: proportional(1.1, { minWidth: 0 }),
        renderCell: (row) => (
          row.result && finishedAt ? (
            <VStack gap={0.5}>
              <DateText value={finishedAt} withTime />
              <Link href={evidenceHref(row.result.checkId)} hasUnderline>Open check</Link>
            </VStack>
          ) : (
            <Text color="secondary">Not run</Text>
          )
        ),
      },
    ];
  return (
    <Table
      aria-label="Slack tests"
      data={rows}
      idKey="ruleId"
      density="compact"
      dividers="rows"
      hasHover
      verticalAlign="middle"
      columns={columns}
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
export default function SlackConnection({ access, onHeaderAction, installError, onInstallErrorShown }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
  /** Why the install that just came back from Slack did not connect, if it did not. */
  installError?: string | null;
  onInstallErrorShown?: () => void;
}) {
  const key = slackConnectionKeys.connection(access);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const headingId = usePageHeadingId();
  const narrow = useIsNarrow();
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

  const configured = connection?.configured ?? false;
  const connected = connection?.connection ?? null;
  const hasLatestRun = connection?.latestRun !== null && connection?.latestRun !== undefined;
  const runLabel = hasLatestRun ? "Run again" : "Run now";

  useEffect(() => {
    if (!configured) {
      onHeaderAction(null);
      return;
    }
    const linksOut = [
      { label: "Open Setup check", href: views["setup-check"].href },
      { label: "Manage connectors", href: views.connectors.href },
    ];
    if (!connected) {
      onHeaderAction(
        <>
          <Button
            label="Connect Slack"
            variant="primary"
            isDisabled={busy !== ""}
            onClick={() => { setDrawerError(""); setDrawer("connect"); }}
          />
          <PageHeaderMenu label="Slack connection actions" items={linksOut} />
        </>,
      );
      return;
    }
    onHeaderAction(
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
            ...linksOut,
            { type: "divider" as const },
            { label: "Disconnect", variant: "destructive" as const, isDisabled: busy !== "", onClick: () => setConfirming(true) },
          ]}
        />
      </>,
    );
  }, [configured, connected, runLabel, busy, mutate, onHeaderAction]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  if (connection === null && !failed) return <WorkspacePending view="slack" />;
  if (connection === null) {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load Slack</Heading>}
        description="The connection could not be read. Try again."
        endContent={<Button label="Retry" onClick={() => void read.refetch()} />}
      />
    );
  }
  if (!connection.configured) {
    return (
      <NotSetUp
        capability="Slack"
        labelledBy={headingId}
        access={access}
        consequence="Slack tests cannot run until the server has a Slack app set up for this workspace."
      />
    );
  }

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

  return (
    <VStack gap={6}>
      <PageHeaderStatus>
        <ConnectorHealthText state={connected ? connection.health : "not_configured"} />
      </PageHeaderStatus>
      {connected?.enterpriseScopeMissing && enterpriseOffered ? (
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
      ) : null}

      {connected?.enterpriseScopeMissing && !enterpriseOffered && (
        <NotSetUp
          capability="Slack Enterprise install"
          access={access}
          headingLevel={2}
          consequence="Two-factor and SSO state cannot be read yet, so the two-factor tests cannot fail on real facts."
        />
      )}

      {connected ? (
        <>
          <Panel>
            <ConnectionFacts>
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
            </ConnectionFacts>
          </Panel>

          <Region
            title="Tests"
            meta={connection.latestRun
              ? <>Last run <DateText value={connection.latestRun.finishedAt} withTime /></>
              : undefined}
            description={!connected.enterpriseInstall
              ? "Slack shows SSO sign-in only to an Enterprise organization install, so here the two-factor tests can pass or record insufficient evidence, but cannot fail."
              : undefined}
          >
            <ResultsTable
              results={results}
              finishedAt={connection.latestRun?.finishedAt ?? null}
              narrow={narrow}
            />
          </Region>

          <Region
            title="Access"
            description="Open Compliance reads the member list only and writes nothing to Slack."
          >
            <VStack gap={3}>
              <Panel>
                <ConnectionFacts>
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
                </ConnectionFacts>
              </Panel>
              {scopes.length > 0 && (
                <Panel as="ul" layout="rows" aria-label="Slack permissions">
                  {scopes.map((scope) => (
                    <li key={scope}>
                      <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                        <Text className="oc-machine-text">{scope}</Text>
                        <LifecycleText
                          kind="connector_scope"
                          state={missingSet.has(scope) ? "missing" : "granted"}
                        />
                      </HStack>
                    </li>
                  ))}
                </Panel>
              )}
            </VStack>
          </Region>
        </>
      ) : (
        <EmptyState
          headingLevel={2}
          title="Connect Slack"
          description="Connect installs the read-only Open Compliance app in your Slack workspace. It reads the member list and nothing else."
        />
      )}

      <ScheduleForm
        connection={connected}
        enterpriseOffered={enterpriseOffered}
        mode={drawer}
        busy={busy === "connect" || busy === "schedule"}
        error={drawerError}
        onClose={() => { setDrawer(null); setDrawerError(""); }}
        onSave={save}
      />

      {confirming && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && busy !== "disconnect") setConfirming(false); }}
          title={`Disconnect ${connected?.teamName ?? "Slack"}?`}
          description="The connector's Slack token is revoked and deleted. Scheduled Slack tests stop until you connect again. Recorded results stay."
          actionLabel="Disconnect"
          isActionLoading={busy === "disconnect"}
          onAction={() => void act("disconnect", disconnectSlack).then(() => setConfirming(false))}
        />
      )}
    </VStack>
  );
}
