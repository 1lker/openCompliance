import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import ScheduleDrawer, { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { NotSetUp } from "../ui/NotSetUp";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { useActionToast } from "../ui/feedback";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { awsConnectionKeys, awsRunRefetchInterval } from "./queries";
import {
  loadAwsConnection,
  runAwsTests,
  scheduleAwsTests,
  verifyAwsConnection,
  type AwsConnection as Connection,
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

/** The AWS account this workspace reads through a read-only role, its schedule and the latest result of each test. */
export default function AwsConnection({ access, onHeaderAction }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const toast = useActionToast();
  const [verification, setVerification] = useState<AwsVerification | null>(null);
  const [verifyFailed, setVerifyFailed] = useState<VerifyFailure | null>(null);
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const [scheduleError, setScheduleError] = useState("");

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

  const configured = load.kind === "ready" && load.connection.configured;
  const running = load.kind === "ready" && load.connection.running;
  useEffect(() => {
    onHeaderAction(configured ? (
      <Button label="Run now" variant="secondary" isLoading={starting || running} isDisabled={starting || running} onClick={runNow} />
    ) : null);
  }, [configured, starting, running, runNow, onHeaderAction]);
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

  function saveSchedule(intervalHours: number, enabled: boolean) {
    setScheduleError("");
    mutateSchedule({ intervalHours, enabled }, {
      onSuccess: (connection) => {
        setConnection(connection);
        setScheduleOpen(false);
        toast.done(enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (!isAccessFailure(error)) setScheduleError("The schedule could not be saved. Try again.");
      },
    });
  }

  if (load.kind === "loading") return <WorkspacePending view="aws" />;
  if (load.kind === "error") {
    return (
      <Banner status="error" role="alert" title={<Heading level={2}>Could not load the AWS account</Heading>}
        description="The connection and the latest results could not be read. Try again."
        endContent={<Button label="Retry" onClick={() => refresh()} />} />
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <NotSetUp capability="AWS account" headingLevel={2} access={access}
        consequence="AWS tests cannot run until the server administrator connects an account through a read-only role. The Prowler report import stays available meanwhile." />
    );
  }

  const schedule = connection.schedule;
  const latestRun = connection.latestRun;
  return (
    <VStack gap={6}>
      <Region title="Connection"
        description="Open Compliance assumes a read-only role in this account for every run and refuses any other account."
        actions={<Button label="Verify connection" variant="secondary" isLoading={verifying} isDisabled={verifying} onClick={verify} />}>
        <Panel>
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Account">
              {connection.accountId ? <Identifier value={connection.accountId} label="AWS account ID" /> : "Not available"}
            </MetadataListItem>
            <MetadataListItem label="Role">{connection.roleName ?? "The server's own credentials"}</MetadataListItem>
            <MetadataListItem label="Regions">{regionList(connection.regions)}</MetadataListItem>
            <MetadataListItem label="Connection"><ConnectorHealthText state={connection.health} /></MetadataListItem>
          </MetadataList>
        </Panel>
        {verifyFailed && (
          <Banner status="error" role="alert" title={verifyFailed.title} description={verifyFailed.description} />
        )}
        {verification && verification.missing.length > 0 && (
          <Banner status="warning" role="status" title={`${verification.missing.length} permission${verification.missing.length === 1 ? " is" : "s are"} missing`}
            description={`The tests that need ${verification.missing.join(", ")} record insufficient evidence until the role is granted them.`} />
        )}
        {verification && verification.missing.length === 0 && (
          <Text as="p" color="secondary">
            Every permission the AWS tests use is granted. A run reads {verification.regions.length} Region{verification.regions.length === 1 ? "" : "s"}: {verification.regions.join(", ")}.
          </Text>
        )}
      </Region>

      <Region title="Schedule"
        actions={
          <HStack gap={2}>
            {schedule?.enabled && (
              <Button label="Turn off" variant="secondary" isDisabled={scheduleBusy}
                onClick={() => saveSchedule(schedule.intervalHours, false)} />
            )}
            <Button label={schedule?.enabled ? "Edit schedule" : "Enable schedule"} variant="secondary"
              onClick={() => { toast.clearFailures(); setScheduleOpen(true); }} />
          </HStack>
        }>
        <Text as="p" color="secondary">
          {schedule?.enabled ? (
            <>Every {schedule.intervalHours} hour{schedule.intervalHours === 1 ? "" : "s"}.{" "}
              {schedule.nextRunAt && <>Next run <DateText value={schedule.nextRunAt} withTime />.</>}</>
          ) : "Not scheduled. The tests run only when you choose Run now."}
        </Text>
      </Region>

      <Region title="Tests"
        meta={running
          ? <LifecycleText kind="connector_run" state="running" />
          : latestRun ? <>Last run <DateText value={latestRun.finishedAt} withTime /></> : undefined}
        description={running
          ? "A run is in progress. Results update here when it ends."
          : latestRun && latestRun.unreadRegions.length > 0
            ? `Not read in the last run: ${latestRun.unreadRegions.join(", ")}. Results that need these Regions are insufficient evidence.`
            : undefined}>
        <Panel as="ul" layout="rows" aria-label="AWS tests">
          {connection.tests.map((test) => (
            <li key={test.ruleId}>
              <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                <VStack gap={1}>
                  <Link href={testHref(test.ruleId)} hasUnderline>{test.title}</Link>
                  <Text type="supporting" color="secondary">{test.statement}</Text>
                  {test.latest && test.latest.unreadRegions.length > 0 && (
                    <Text type="supporting" color="secondary">Not read: {test.latest.unreadRegions.join(", ")}</Text>
                  )}
                </VStack>
                <HStack gap={3} vAlign="center">
                  <CheckResultBadge result={(test.latest?.outcome ?? "not_run") as CheckResult} />
                  {test.latest && <Link href={evidenceHref(test.latest.checkId)} hasUnderline>Open check</Link>}
                </HStack>
              </HStack>
            </li>
          ))}
        </Panel>
      </Region>

      <ScheduleDrawer isOpen={scheduleOpen} enabled={schedule?.enabled ?? false}
        intervalHours={schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS} busy={scheduleBusy} error={scheduleError}
        subtitle={SCHEDULE_SUBTITLE}
        onSave={(hours) => saveSchedule(hours, true)} onClose={() => setScheduleOpen(false)} />
    </VStack>
  );
}
