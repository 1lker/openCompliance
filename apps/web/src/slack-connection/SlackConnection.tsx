import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, pixel, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { MAX_INTERVAL_HOURS, isInterval } from "../github-schedule/ScheduleDrawer";
import { DateText } from "../ui/DateText";
import { NotSetUp } from "../ui/NotSetUp";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { WorkspacePending } from "../WorkspaceFeedback";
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

function ScheduleForm({ connection, isOpen, busy, error, onClose, onSave }: {
  connection: Connection["connection"];
  isOpen: boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSave: (schedule: SlackSchedule) => void;
}) {
  const [interval, setInterval] = useState("");
  const [limit, setLimit] = useState("");
  useEffect(() => {
    if (!isOpen) return;
    setInterval(connection ? String(connection.intervalHours) : "");
    setLimit(connection?.maxOwnersAndAdmins == null ? "" : String(connection.maxOwnersAndAdmins));
  }, [isOpen, connection]);
  const hours = Number(interval.trim());
  const intervalValid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const limitValid = limit.trim() === "" || /^[0-9]+$/.test(limit.trim());
  const reason = !intervalValid ? INTERVAL_RULE : !limitValid ? LIMIT_RULE : undefined;
  return (
    <FormDrawer isOpen={isOpen} title={connection ? "Edit schedule" : "Connect Slack"}
      subtitle="The tests read the member list only. Slack states no number for owners and admins, so set the limit you accept."
      onClose={onClose} isSubmitting={busy} submitLabel={connection ? "Save schedule" : "Continue to Slack"}
      disabledReason={reason} error={error || undefined}
      onSubmit={() => {
        if (reason || busy) return;
        onSave({ intervalHours: hours, maxOwnersAndAdmins: limit.trim() === "" ? null : Number(limit.trim()) });
      }}>
      <TextInput label="Run every (hours)" type="text" inputMode="numeric" description={INTERVAL_RULE}
        value={interval} onChange={setInterval} />
      <TextInput label="Most owners and admins" type="text" inputMode="numeric"
        description="Without a limit, the count test records insufficient evidence." value={limit} onChange={setLimit} />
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
  const [connection, setConnection] = useState<Connection | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState<Busy>("");
  const [error, setError] = useState("");
  const [drawer, setDrawer] = useState(false);
  const [confirming, setConfirming] = useState(false);

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      setConnection(await readSlackConnection(signal));
      setFailed(false);
    } catch {
      if (!signal?.aborted) setFailed(true);
    }
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const act = useCallback(async (kind: Busy, action: () => Promise<Connection | void>) => {
    setBusy(kind);
    setError("");
    try {
      const next = await action();
      if (next) setConnection(next);
      return true;
    } catch {
      setError("Slack could not complete this. Try again, or check the connection in Setup check.");
      return false;
    } finally {
      setBusy("");
    }
  }, []);

  const connected = connection?.connection ?? null;
  useEffect(() => {
    if (!connection?.configured) {
      onHeaderAction(null);
      return;
    }
    onHeaderAction(connected
      ? <Button label="Run now" variant="primary" isLoading={busy === "run"} isDisabled={busy !== ""}
          onClick={() => void act("run", runSlackTests)} />
      : <Button label="Connect Slack" variant="primary" isDisabled={busy !== ""} onClick={() => setDrawer(true)} />);
  }, [connection, connected, busy, act, onHeaderAction]);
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
    if (connected) {
      void act("schedule", () => scheduleSlackTests(schedule)).then((done) => done && setDrawer(false));
      return;
    }
    void act("connect", async () => {
      const started = await startSlackInstall(schedule);
      if (started.authorizationUrl) {
        window.location.assign(started.authorizationUrl);
        return;
      }
      setDrawer(false);
      return readSlackConnection();
    });
  };

  const results = connection.latestRun?.checks ?? [];
  return (
    <VStack gap={6}>
      {error && <Banner status="error" title={error} />}
      <Region title="Connection" actions={connected ? (
        <MoreMenu label="Slack connection actions" size="lg" alignment="end" items={[
          { label: "Verify connection", onClick: () => void act("verify", verifySlackConnection) },
          { label: "Edit schedule", onClick: () => setDrawer(true) },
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
              <MetadataListItem label="Permissions">
                {connected.missingScopes.length === 0
                  ? "Read the member list"
                  : `Missing: ${connected.missingScopes.join(", ")}`}
              </MetadataListItem>
              <MetadataListItem label="Schedule">
                <Text>Every {connected.intervalHours} hours, next <DateText value={connected.nextRunAt} /></Text>
              </MetadataListItem>
              <MetadataListItem label="Connected by">
                {connected.connectedBy.displayName || connected.connectedBy.id}
              </MetadataListItem>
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
          {results.length > 0
            ? <Panel layout="flush"><ResultsTable results={results} /></Panel>
            : <Panel><Text color="secondary">No run yet. The first scheduled run starts within a minute, or choose Run now.</Text></Panel>}
        </Region>
      )}
      <ScheduleForm connection={connected} isOpen={drawer} busy={busy === "connect" || busy === "schedule"} error={error}
        onClose={() => setDrawer(false)} onSave={save} />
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
