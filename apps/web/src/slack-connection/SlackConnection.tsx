import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, pixel, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { DEFAULT_INTERVAL_HOURS, MAX_INTERVAL_HOURS, isInterval } from "../github-schedule/ScheduleDrawer";
import { DateText } from "../ui/DateText";
import { NotSetUp } from "../ui/NotSetUp";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { WorkspacePending } from "../WorkspaceFeedback";
import { slackConnectionKeys } from "./queries";
import {
  disconnectSlack, readSlackConnection, runSlackTests, scheduleSlackTests, startSlackInstall, verifySlackConnection,
  type SlackConnection as Connection, type SlackSchedule, type SlackTestResult,
} from "./transport";

const TEST_NAMES: Record<string, string> = {
  "slack.admins-2fa-or-sso": "Owners and admins use two-factor authentication",
  "slack.all-users-2fa-or-sso": "Members use two-factor authentication",
  "slack.owner-admin-count": "Owners and admins within the limit",
};

const PLAN_NAMES: Record<string, string> = {
  enterprise: "Enterprise",
  not_enterprise: "Free, Pro or Business+",
};

const INTERVAL_RULE = `Enter a whole number of hours from 1 to ${MAX_INTERVAL_HOURS}.`;
const LIMIT_RULE = "Leave empty, or enter a whole number of 0 or more.";

type Busy = "" | "connect" | "schedule" | "verify" | "run" | "disconnect";

/** What the drawer does: connect (or reconnect through the Enterprise install), or edit the schedule. */
type DrawerMode = "connect" | "reconnect" | "schedule";

function ScheduleForm({ connection, mode, busy, error, onClose, onSave }: {
  connection: Connection["connection"];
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
  useEffect(() => {
    if (!isOpen) return;
    setInterval(String(connection?.intervalHours ?? DEFAULT_INTERVAL_HOURS));
    setLimit(connection?.maxOwnersAndAdmins == null ? "" : String(connection.maxOwnersAndAdmins));
    setEnterprise(mode === "reconnect" || (connection?.enterpriseInstall ?? false));
    setSsoEnforcesMfa(connection?.ssoEnforcesMfa ?? false);
  }, [isOpen, mode, connection]);
  const enterprisePath = installing ? enterprise : (connection?.enterpriseInstall ?? false);
  const hours = Number(interval.trim());
  const intervalValid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const limitValid = limit.trim() === "" || /^[0-9]+$/.test(limit.trim());
  const reason = !intervalValid ? INTERVAL_RULE : !limitValid ? LIMIT_RULE : undefined;
  return (
    <FormDrawer isOpen={isOpen} title={mode === "schedule" ? "Edit schedule" : mode === "reconnect" ? "Reconnect Slack" : "Connect Slack"}
      subtitle="The tests read the member list only. Slack states no number for owners and admins, so set the limit you accept."
      onClose={onClose} isSubmitting={busy} submitLabel={installing ? "Continue to Slack" : "Save schedule"}
      disabledReason={reason} error={error || undefined}
      onSubmit={() => {
        if (reason || busy) return;
        onSave({
          intervalHours: hours,
          maxOwnersAndAdmins: limit.trim() === "" ? null : Number(limit.trim()),
          enterpriseInstall: installing ? enterprise : undefined,
          ssoEnforcesMfa: enterprisePath && ssoEnforcesMfa,
        });
      }}>
      <TextInput label="Run every (hours)" type="text" inputMode="numeric" description={INTERVAL_RULE}
        value={interval} onChange={setInterval} />
      <TextInput label="Most owners and admins" type="text" inputMode="numeric"
        description="Without a limit, the count test records insufficient evidence." value={limit} onChange={setLimit} />
      {installing && (
        <CheckboxInput label="Enterprise organization"
          description="Install the app on the whole organization as an Org Owner or Admin. It also reads each member's two-factor and SSO state, so the two-factor tests can fail."
          value={enterprise} onChange={setEnterprise} isDisabled={busy} />
      )}
      {enterprisePath && (
        <CheckboxInput label="Our identity provider enforces MFA"
          description="Members who sign in through SSO then count as using two-factor authentication."
          value={ssoEnforcesMfa} onChange={setSsoEnforcesMfa} isDisabled={busy} />
      )}
    </FormDrawer>
  );
}

function ResultsTable({ results }: { results: SlackTestResult[] }) {
  const columns: TableColumn<SlackTestResult>[] = [
    {
      key: "test", header: "Test", width: proportional(1, { minWidth: 0 }),
      renderCell: (result) => (
        <VStack gap={1}>
          <Text weight="semibold">{TEST_NAMES[result.ruleId] ?? result.ruleId}</Text>
          <Text color="secondary">{result.description}</Text>
        </VStack>
      ),
    },
    {
      key: "result", header: "Result", width: pixel(200),
      renderCell: (result) => <CheckResultBadge result={result.outcome as CheckResult} />,
    },
  ];
  return <Table aria-label="Slack tests" data={results} idKey="ruleId" density="compact" verticalAlign="top" columns={columns} />;
}

/** The Slack connection: its state, team and plan, and the latest result of each Slack test. */
export default function SlackConnection({ access, onHeaderAction }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const key = slackConnectionKeys.connection(access);
  const queryClient = useQueryClient();
  const read = useQuery({ queryKey: key, queryFn: ({ signal }) => readSlackConnection(signal) });
  const connection = read.data ?? null;
  const failed = read.isError && !read.data;
  const [error, setError] = useState("");
  const [drawer, setDrawer] = useState<DrawerMode | null>(null);
  const [confirming, setConfirming] = useState(false);

  const mutation = useMutation({
    mutationFn: ({ action }: { kind: Busy; action: () => Promise<Connection | void> }) => action(),
    onMutate: () => setError(""),
    onSuccess: (next) => {
      if (next) queryClient.setQueryData(key, next);
    },
    onError: () => setError("Slack could not complete this. Try again, or check the connection in Setup check."),
  });
  const busy: Busy = mutation.isPending ? mutation.variables.kind : "";
  const { mutateAsync } = mutation;
  const act = async (kind: Busy, action: () => Promise<Connection | void>) => {
    try {
      await mutateAsync({ kind, action });
      return true;
    } catch {
      return false;
    }
  };

  const connected = connection?.connection ?? null;
  useEffect(() => {
    if (!connection?.configured) {
      onHeaderAction(null);
      return;
    }
    onHeaderAction(connected
      ? <Button label="Run now" variant="primary" isLoading={busy === "run"} isDisabled={busy !== ""}
          onClick={() => { mutation.mutate({ kind: "run", action: runSlackTests }); }} />
      : <Button label="Connect Slack" variant="primary" isDisabled={busy !== ""} onClick={() => setDrawer("connect")} />);
  }, [connection, connected, busy, mutation.mutate, onHeaderAction]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  if (connection === null && !failed) return <WorkspacePending view="slack" />;
  if (connection === null) {
    return <Banner status="error" title="The Slack connection could not be read"
      description="Reload the page to try again." />;
  }
  if (!connection.configured) {
    return (
      <Panel>
        <NotSetUp capability="Slack" access={access} headingLevel={2}
          consequence="Slack tests cannot run until the server has a Slack app set up for this workspace." />
      </Panel>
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
  return (
    <VStack gap={6}>
      {error && <Banner status="error" title={error} />}
      {connected?.enterpriseScopeMissing && (
        <Banner status="info" title="Reconnect through the Enterprise install"
          description="This workspace belongs to an Enterprise organization, but the connection cannot read two-factor and SSO state. Reconnect so the two-factor tests can fail on real facts."
          endContent={<Button label="Reconnect" variant="secondary" isDisabled={busy !== ""}
            onClick={() => setDrawer("reconnect")} />} />
      )}
      <Region title="Connection" actions={connected ? (
        <MoreMenu label="Slack connection actions" size="lg" alignment="end" items={[
          { label: "Verify connection", onClick: () => void act("verify", verifySlackConnection) },
          { label: "Edit schedule", onClick: () => setDrawer("schedule") },
          { type: "divider" as const },
          { label: "Disconnect", variant: "destructive" as const, onClick: () => setConfirming(true) },
        ]} />
      ) : undefined}>
        <Panel>
          {connected ? (
            <MetadataList>
              <MetadataListItem label="Status"><ConnectorHealthText state={connection.health} /></MetadataListItem>
              <MetadataListItem label="Slack workspace">{connected.teamName}</MetadataListItem>
              <MetadataListItem label="Plan">{PLAN_NAMES[connected.plan] ?? connected.plan}</MetadataListItem>
              <MetadataListItem label="Install">
                {connected.enterpriseInstall ? "Enterprise organization" : "Workspace"}
              </MetadataListItem>
              <MetadataListItem label="Permissions">
                {connected.missingScopes.length === 0
                  ? "Read the member list"
                  : `Missing: ${connected.missingScopes.join(", ")}`}
              </MetadataListItem>
              <MetadataListItem label="Schedule">
                <Text>Every {connected.intervalHours} hours, next <DateText value={connected.nextRunAt} /></Text>
              </MetadataListItem>
              <MetadataListItem label="Connected by"><Person person={connected.connectedBy} /></MetadataListItem>
            </MetadataList>
          ) : (
            <VStack gap={2}>
              <ConnectorHealthText state="not_configured" />
              <Text color="secondary">
                Connect installs the read-only Open Compliance app in your Slack workspace. It reads the member list and
                nothing else.
              </Text>
            </VStack>
          )}
        </Panel>
      </Region>
      {connected && (
        <Region title="Tests" meta={connection.latestRun
          ? <Text color="secondary">Last run <DateText value={connection.latestRun.finishedAt} /></Text>
          : undefined}>
          {!connected.enterpriseInstall && (
            <Text color="secondary">
              Slack shows SSO sign-in only to an Enterprise organization install, so here the two-factor tests can
              pass or record insufficient evidence, but cannot fail.
            </Text>
          )}
          {results.length > 0
            ? <Panel layout="flush"><ResultsTable results={results} /></Panel>
            : <Panel><Text color="secondary">No run yet. The first scheduled run starts within a minute, or choose Run now.</Text></Panel>}
        </Region>
      )}
      <ScheduleForm connection={connected} mode={drawer} busy={busy === "connect" || busy === "schedule"} error={error}
        onClose={() => setDrawer(null)} onSave={save} />
      {confirming && (
        <AlertDialog isOpen
          onOpenChange={(open) => { if (!open && busy !== "disconnect") setConfirming(false); }}
          title={`Disconnect ${connected?.teamName ?? "Slack"}?`}
          description="The connector's Slack token is revoked and deleted. Scheduled Slack tests stop until you connect again. Recorded results stay."
          actionLabel="Disconnect" isActionLoading={busy === "disconnect"}
          onAction={() => void act("disconnect", disconnectSlack).then(() => setConfirming(false))} />
      )}
    </VStack>
  );
}
