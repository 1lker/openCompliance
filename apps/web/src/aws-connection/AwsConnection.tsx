import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderMenu, PageHeaderStatus, usePageHeadingId } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { awsConnectionKeys, awsRunRefetchInterval } from "./queries";
import {
  loadAwsConnection,
  runAwsTests,
  scheduleAwsTests,
  verifyAwsConnection,
  type AwsConnection as Connection,
  type AwsTest,
  type AwsVerification,
} from "./transport";

const SCHEDULE_SUBTITLE = "Scheduled runs read the account at this interval, in UTC, until you turn the schedule off.";

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };

type VerifyFailure = { title: string; description: string };

/** What a refused Verify connection means, in the words Setup check uses for the same reason. */
function verifyFailure(error: unknown): VerifyFailure {
  const code = error instanceof ControlApiError ? error.code : undefined;
  switch (code) {
    case "aws_account_mismatch":
      return {
        title: "The role belongs to another AWS account",
        description: "The role belongs to another AWS account than OPEN_COMPLIANCE_AWS_ACCOUNT_ID. Nothing was read.",
      };
    case "aws_regions_unreadable":
      return {
        title: "The account's Regions could not be listed",
        description: "Nothing was read. Grant the role ec2:DescribeRegions, or set OPEN_COMPLIANCE_AWS_REGIONS, then verify again.",
      };
    case "aws_region_missing":
      return {
        title: "No AWS Region is set",
        description: "Set AWS_REGION, a region in the AWS profile, or OPEN_COMPLIANCE_AWS_REGIONS.",
      };
    case "aws_assume_role_failed":
      return {
        title: "The role could not be assumed",
        description: "Check the trusted principal, the external ID and that the source credentials have not expired, then verify again. Setup check names the reason.",
      };
    default:
      return { title: "The connection could not be verified", description: "Try again. Setup check names the reason." };
  }
}

/** A signed-out or refused write: the shared mutation path already sends it to the sign-in or the refusal. */
function isAccessFailure(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

function regionList(regions: readonly string[]): string {
  return regions.length === 0 ? "Every Region enabled for the account" : regions.join(", ");
}

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function PageNotice({
  refreshFailure,
  disconnected,
  verifyFailed,
  verification,
  unreadRegions,
}: {
  refreshFailure: { loadedAt: string; retry: () => void } | null;
  disconnected: boolean;
  verifyFailed: VerifyFailure | null;
  verification: AwsVerification | null;
  unreadRegions: readonly string[];
}) {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="AWS data could not be refreshed"
        description={<>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />}
      />
    );
  }
  if (disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title="AWS is disconnected"
        description={(
          <span>
            Scheduled runs are stopped and earlier results stay. Reconnect AWS on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run the tests again.
          </span>
        )}
      />
    );
  }
  if (verifyFailed) {
    return <Banner status="error" role="alert" title={verifyFailed.title} description={verifyFailed.description} />;
  }
  if (verification && verification.missing.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`${verification.missing.length} permission${verification.missing.length === 1 ? " is" : "s are"} missing`}
        description={`The tests that need ${verification.missing.join(", ")} record insufficient evidence until the role is granted them.`}
      />
    );
  }
  if (unreadRegions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Not every Region could be read in the last run"
        description={`Not read in the last run: ${unreadRegions.join(", ")}. Results that need these Regions are insufficient evidence.`}
      />
    );
  }
  return null;
}

function TestsTable({
  tests,
  finishedAt,
  narrow,
}: {
  tests: readonly AwsTest[];
  finishedAt: string | null;
  narrow: boolean;
}) {
  const columns: TableColumn<AwsTest>[] = narrow
    ? [{
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (test) => (
        <VStack gap={1}>
          <Link href={testHref(test.ruleId)} hasUnderline>{test.title}</Link>
          <Text type="supporting" color="secondary">{test.statement}</Text>
          {test.latest && test.latest.unreadRegions.length > 0 && (
            <Text type="supporting" color="secondary">Not read: {test.latest.unreadRegions.join(", ")}</Text>
          )}
          <HStack gap={3} vAlign="center" wrap="wrap">
            <CheckResultBadge result={(test.latest?.outcome ?? "not_run") as CheckResult} />
            {test.latest && finishedAt && (
              <Text type="supporting" color="secondary"><DateText value={finishedAt} withTime /></Text>
            )}
            {test.latest && <Link href={evidenceHref(test.latest.checkId)} hasUnderline>Open check</Link>}
          </HStack>
        </VStack>
      ),
    }]
    : [
      {
        key: "test",
        header: "Test",
        width: proportional(2.1, { minWidth: 0 }),
        renderCell: (test) => (
          <VStack gap={0.5}>
            <Link href={testHref(test.ruleId)} hasUnderline>{test.title}</Link>
            <Text type="supporting" color="secondary">{test.statement}</Text>
            {test.latest && test.latest.unreadRegions.length > 0 && (
              <Text type="supporting" color="secondary">Not read: {test.latest.unreadRegions.join(", ")}</Text>
            )}
          </VStack>
        ),
      },
      {
        key: "result",
        header: "Result",
        width: pixel(CHECK_RESULT_COLUMN_WIDTH),
        renderCell: (test) => <CheckResultBadge result={(test.latest?.outcome ?? "not_run") as CheckResult} />,
      },
      {
        key: "checked",
        header: "Checked",
        width: proportional(1.1, { minWidth: 0 }),
        renderCell: (test) => (
          test.latest ? (
            <VStack gap={0.5}>
              {finishedAt && <DateText value={finishedAt} withTime />}
              <Link href={evidenceHref(test.latest.checkId)} hasUnderline>Open check</Link>
            </VStack>
          ) : (
            <Text color="secondary">Not run yet</Text>
          )
        ),
      },
    ];
  return (
    <Table
      aria-label="AWS tests"
      data={[...tests]}
      idKey="ruleId"
      density="compact"
      dividers="rows"
      hasHover
      verticalAlign="middle"
      columns={columns}
    />
  );
}

/** The AWS account this workspace reads through a read-only role, its schedule and the latest result of each test. */
export default function AwsConnection({ access, onHeaderAction }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const toast = useActionToast();
  const headingId = usePageHeadingId();
  const narrow = useIsNarrow();
  const [verification, setVerification] = useState<AwsVerification | null>(null);
  const [verifyFailed, setVerifyFailed] = useState<VerifyFailure | null>(null);
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const queryKey = awsConnectionKeys.connection(access);
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadAwsConnection(access, signal),
    refetchInterval: (current) => awsRunRefetchInterval(current.state.data),
  });
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };
  /** A started run and a schedule change return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => queryClient.setQueryData(awsConnectionKeys.connection(access), connection),
    [access, queryClient],
  );
  /** Verify connection changes the health the server derives; read the connection again. */
  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: awsConnectionKeys.connection(access), exact: true }),
    [access, queryClient],
  );

  const { mutate: mutateRun, isPending: starting } = useMutation({
    mutationFn: () => runAwsTests(access),
    onSuccess: (connection) => {
      setConnection(connection);
      toast.done("Run started");
    },
  });
  const runNow = useCallback(function runNow() {
    mutateRun(undefined, {
      onError: (error) => {
        if (isAccessFailure(error)) return;
        if (error instanceof ControlApiError && error.code === "aws_run_in_progress") {
          toast.failed("A run is already in progress");
          refresh();
        } else if (error instanceof ControlApiError && error.code === "connector_disconnected") {
          toast.failed("AWS is disconnected");
          refresh();
        } else {
          toast.failed("The AWS tests could not run.", { retry: runNow });
        }
      },
    });
  }, [mutateRun, refresh, toast]);
  const { mutate: mutateVerify, isPending: verifying } = useMutation({ mutationFn: () => verifyAwsConnection(access) });
  const { mutate: mutateSchedule, isPending: scheduleBusy } = useMutation({
    mutationFn: ({ intervalHours, enabled }: { intervalHours: number; enabled: boolean }) =>
      scheduleAwsTests(access, intervalHours, enabled),
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "aws", connected),
    onSuccess: () => refresh(),
  });

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setScheduleOpen(true);
  }, [toast]);

  const openDisconnect = useCallback(() => {
    toast.clearFailures();
    setDisconnectError("");
    setConfirmingDisconnect(true);
  }, [toast]);

  const saveSchedule = useCallback((intervalHours: number, enabled: boolean, fromDialog: boolean) => {
    setScheduleError("");
    mutateSchedule({ intervalHours, enabled }, {
      onSuccess: (connection) => {
        setConnection(connection);
        setScheduleOpen(false);
        toast.done(enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const message = error instanceof ControlApiError && error.code === "connector_disconnected"
          ? "AWS is disconnected"
          : "The schedule could not be saved. Try again.";
        if (error instanceof ControlApiError && error.code === "connector_disconnected") refresh();
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
      },
    });
  }, [mutateSchedule, refresh, setConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("AWS is connected again."),
      onError: (error) => {
        if (isAccessFailure(error)) return;
        toast.failed("AWS could not be reconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const configured = load.kind === "ready" && load.connection.configured;
  const disconnected = load.kind === "ready" && load.connection.disconnected;
  const running = load.kind === "ready" && load.connection.running;
  const schedule = load.kind === "ready" ? load.connection.schedule : null;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = load.kind === "ready" && load.connection.latestRun ? "Run again" : "Run now";

  useEffect(() => {
    if (!configured) {
      onHeaderAction(null);
      return;
    }
    onHeaderAction(
      <>
        {!scheduleOn && (
          <Button
            label="Enable schedule"
            variant="secondary"
            isDisabled={scheduleBusy || disconnected}
            onClick={openSchedule}
          />
        )}
        <Button
          label={runLabel}
          variant="secondary"
          isLoading={starting || running}
          isDisabled={starting || running || disconnected}
          onClick={runNow}
        />
        <PageHeaderMenu
          label="AWS connection actions"
          items={[
            ...(scheduleOn ? [
              { label: "Edit schedule", isDisabled: scheduleBusy || disconnected, onClick: openSchedule },
              {
                label: "Disable schedule",
                isDisabled: scheduleBusy,
                onClick: () => saveSchedule(intervalHours, false, false),
              },
              { type: "divider" as const },
            ] : []),
            { label: "Open Setup check", href: views["setup-check"].href },
            { label: "Manage connectors", href: views.connectors.href },
            { type: "divider" as const },
            ...(disconnected
              ? [{ label: "Reconnect", isDisabled: togglingConnection, onClick: reconnect }]
              : [{ label: "Disconnect", variant: "destructive" as const, isDisabled: togglingConnection, onClick: openDisconnect }]),
          ]}
        />
      </>,
    );
  }, [
    configured,
    scheduleOn,
    scheduleBusy,
    disconnected,
    runLabel,
    starting,
    running,
    intervalHours,
    togglingConnection,
    openSchedule,
    openDisconnect,
    reconnect,
    runNow,
    saveSchedule,
    onHeaderAction,
  ]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  function verify() {
    setVerifyFailed(null);
    mutateVerify(undefined, {
      onSuccess: (result) => {
        setVerification(result);
        refresh();
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        setVerification(null);
        setVerifyFailed(verifyFailure(error));
        refresh();
      },
    });
  }

  function confirmDisconnect() {
    setDisconnectError("");
    mutateConnection(false, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done("AWS is disconnected.");
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        setDisconnectError("AWS could not be disconnected. Try again.");
      },
    });
  }

  if (load.kind === "loading") return <WorkspacePending view="aws" />;
  if (load.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load the AWS account</Heading>}
        description="The connection and the latest results could not be read. Try again."
        endContent={<Button label="Retry" onClick={() => refresh()} />}
      />
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <NotSetUp
        capability="AWS"
        labelledBy={headingId}
        access={access}
        consequence="AWS tests cannot run until the server administrator connects an account through a read-only role. The Prowler report import stays available meanwhile."
      />
    );
  }

  const latestRun = connection.latestRun;
  return (
    <VStack gap={6}>
      <PageHeaderStatus>
        <ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />
      </PageHeaderStatus>
      <PageNotice
        refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null}
        disconnected={disconnected}
        verifyFailed={verifyFailed}
        verification={verification}
        unreadRegions={latestRun?.unreadRegions ?? []}
      />
      <Panel>
        <ConnectionFacts>
          <MetadataListItem label="Account">
            {connection.accountId
              ? <Text className="oc-machine-text">{connection.accountId}</Text>
              : "Not available"}
          </MetadataListItem>
          <MetadataListItem label="Schedule">
            {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
          </MetadataListItem>
          <MetadataListItem label="Latest run">
            {running ? <LifecycleText kind="connector_run" state="running" />
              : latestRun ? <DateText value={latestRun.finishedAt} withTime /> : "No run yet"}
          </MetadataListItem>
          <MetadataListItem label="Next run">
            {disconnected
              ? "Stopped"
              : schedule?.enabled && schedule.nextRunAt
                ? <DateText value={schedule.nextRunAt} withTime />
                : "Not scheduled"}
          </MetadataListItem>
          <MetadataListItem label="Regions">{regionList(connection.regions)}</MetadataListItem>
        </ConnectionFacts>
      </Panel>

      <Region
        title="Tests"
        meta={running
          ? <LifecycleText kind="connector_run" state="running" />
          : latestRun ? <>Last run <DateText value={latestRun.finishedAt} withTime /></> : undefined}
        description={running ? "A run is in progress. Results update here when it ends." : undefined}
      >
        <TestsTable
          tests={connection.tests}
          finishedAt={latestRun?.finishedAt ?? null}
          narrow={narrow}
        />
      </Region>

      <ActionRegion
        title="Access"
        description="Open Compliance assumes a read-only role in this account for every run and refuses any other account."
        actions={(
          <Button
            label="Verify connection"
            variant="secondary"
            isLoading={verifying}
            isDisabled={verifying || disconnected}
            onClick={verify}
          />
        )}
      >
        <Panel>
          <ConnectionFacts>
            <MetadataListItem label="Role">
              {connection.roleName ?? "The server's own credentials"}
            </MetadataListItem>
            {verification && verification.missing.length === 0 && (
              <MetadataListItem label="Verified Regions">
                {`${verification.regions.length} Region${verification.regions.length === 1 ? "" : "s"}: ${verification.regions.join(", ")}`}
              </MetadataListItem>
            )}
          </ConnectionFacts>
        </Panel>
        {verification && verification.permissions.length > 0 && (
          <Panel as="ul" layout="rows" aria-label="AWS permissions">
            {verification.permissions.map((permission) => (
              <li key={permission.action}>
                <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                  <Text className="oc-machine-text">{permission.action}</Text>
                  <LifecycleText
                    kind="connector_scope"
                    state={permission.granted ? "granted" : "missing"}
                  />
                </HStack>
              </li>
            ))}
          </Panel>
        )}
      </ActionRegion>

      {scheduleOpen && (
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={scheduleBusy}
          error={scheduleError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => saveSchedule(hours, true, true)}
          onClose={() => setScheduleOpen(false)}
        />
      )}

      {confirmingDisconnect && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !togglingConnection) setConfirmingDisconnect(false); }}
          title="Disconnect AWS?"
          description={[
            disconnectError,
            "No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later on Connectors.",
          ].filter(Boolean).join(" ")}
          actionLabel="Disconnect"
          isActionLoading={togglingConnection}
          onAction={confirmDisconnect}
        />
      )}
    </VStack>
  );
}
