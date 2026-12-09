import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { testHref } from "../test-catalog/display";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineRow,
  ItemLines,
  MachineText,
  Page,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TightStack,
  type FactItem,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { ISM_1660_POLICY_NAME, ISM_1660_RULE_ID, ISM_1660_SCOPED_POLICY } from "./ism1660Policy";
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
const AWS_MARK = { kind: "connector", id: "aws" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };

type VerifyFailure = { title: string; description: string };

/** What a refused Verify connection means, in the words Setup check uses for the same reason. */
function verifyFailure(error: unknown): VerifyFailure {
  const code = apiErrorCode(error);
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

function regionList(regions: readonly string[]): string {
  return regions.length === 0 ? "Every Region enabled for the account" : regions.join(", ");
}

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function pageNotice({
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
}): ReactNode {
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
          <>
            Scheduled runs are stopped and earlier results stay. Reconnect AWS on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run the tests again.
          </>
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
  return undefined;
}

function TestsTable({
  tests,
  finishedAt,
}: {
  tests: readonly AwsTest[];
  finishedAt: string | null;
}) {
  const narrowColumns: TableColumn<AwsTest>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (test) => (
        <ItemLines
          lead={<Link href={testHref(test.ruleId)} hasUnderline>{test.title}</Link>}
          body={<Text color="secondary">{test.statement}</Text>}
        >
          {test.latest && test.latest.unreadRegions.length > 0 && (
            <Text type="supporting" color="secondary">Not read: {test.latest.unreadRegions.join(", ")}</Text>
          )}
          <InlineRow>
            <CheckResultBadge result={(test.latest?.outcome ?? "not_run") as CheckResult} />
            {test.latest && finishedAt && (
              <Text type="supporting" color="secondary"><DateText value={finishedAt} withTime /></Text>
            )}
            {test.latest && <Link href={evidenceHref(test.latest.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </ItemLines>
      ),
    },
  ];
  const columns: TableColumn<AwsTest>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2.1, { minWidth: 0 }),
      renderCell: (test) => (
        <ItemLines
          lead={<Link href={testHref(test.ruleId)} hasUnderline>{test.title}</Link>}
          body={<Text color="secondary">{test.statement}</Text>}
        >
          {test.latest && test.latest.unreadRegions.length > 0 && (
            <Text type="supporting" color="secondary">Not read: {test.latest.unreadRegions.join(", ")}</Text>
          )}
        </ItemLines>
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
          <TightStack>
            {finishedAt && <DateText value={finishedAt} withTime />}
            <Link href={evidenceHref(test.latest.checkId)} hasUnderline>Open check</Link>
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
      aria-label="AWS tests"
      data={tests}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

const IDENTITY_CENTER_SETTINGS = [
  {
    ruleId: "aws-identity-center-privileged-access-approved",
    label: "Privileged access approved Settings",
    setting: "approved_admin_principals",
    summary: "Approve workforce user IDs, usernames, or email addresses permitted to hold administrator permission sets.",
  },
  {
    ruleId: "aws-identity-center-leavers-deactivated",
    label: "Leaver account deactivation Settings",
    setting: "leaver_grace_days",
    summary: "Set how many days after an HR roster end date an enabled Identity Center account must be disabled or removed.",
  },
  {
    ruleId: "aws-identity-center-session-duration",
    label: "Permission set session duration Settings",
    setting: "max_session_duration_hours",
    summary: "Set the maximum allowed permission set session length in whole hours (1 to 12).",
  },
] as const;

function IdentityCenterScopeRegion() {
  return (
    <Region
      level={2}
      title="AWS IAM Identity Center"
      description={(
        <>
          IAM Identity Center checks reuse this read-only AWS role: AWS managed{" "}
          <MachineText color="secondary">SecurityAudit</MachineText> already includes the 11 read-only{" "}
          <MachineText color="secondary">sso:*</MachineText> and{" "}
          <MachineText color="secondary">identitystore:*</MachineText> actions. Deploy the role in the
          AWS Organizations management account or a delegated administrator account; active instances are
          read across whichever selected Regions host them.
        </>
      )}
    >
      <Rows aria-label="AWS IAM Identity Center test settings">
        {IDENTITY_CENTER_SETTINGS.map((item) => (
          <ListItem
            key={item.ruleId}
            align="first-line"
            label={(
              <Link href={testRecordHref(item.ruleId, "settings")} hasUnderline>
                {item.label}
              </Link>
            )}
            description={(
              <Text color="secondary">
                <MachineText color="secondary">{item.setting}</MachineText>
                {" — "}
                {item.summary}
              </Text>
            )}
          />
        ))}
      </Rows>
      <Text as="p" color="secondary">
        AWS does not expose IAM Identity Center MFA enforcement settings or per-user MFA device
        registrations over API. When Identity Center is federated to an external identity provider,
        check workforce MFA through{" "}
        <Link href={views.okta.href} hasUnderline>{views.okta.label}</Link>,{" "}
        <Link href={views.entra.href} hasUnderline>{views.entra.label}</Link>, or{" "}
        <Link href={views["google-workspace"].href} hasUnderline>{views["google-workspace"].label}</Link>;
        when using Identity Center&apos;s built-in directory, record manual AWS console evidence.
      </Text>
    </Region>
  );
}

function OptionalAppControlPolicyRegion({ roleName }: { roleName: string | null }) {
  const targetRole = roleName ?? "OpenComplianceReadOnly";
  return (
    <Region
      level={2}
      title="Optional ISM-1660 application control logging policy"
      description={(
        <>
          Opt-in addition to the default read-only role (
          <MachineText color="secondary">SecurityAudit</MachineText> and{" "}
          <MachineText color="secondary">OpenComplianceBackupRestoreReadOnly</MachineText>).{" "}
          <MachineText color="secondary">ssm:GetParameter</MachineText> and{" "}
          <MachineText color="secondary">logs:FilterLogEvents</MachineText> are excluded from the default
          role because they read SSM parameter values and CloudWatch log event bodies. Attach this scoped
          inline policy (<MachineText color="secondary">{ISM_1660_POLICY_NAME}</MachineText>) to{" "}
          <MachineText color="secondary">{targetRole}</MachineText> only if you enable the ISM-1660
          CloudWatch application control logging test.
        </>
      )}
    >
      <ContentStack>
        <Text as="p" color="secondary">
          Replace <MachineText color="secondary">&lt;region&gt;</MachineText>,{" "}
          <MachineText color="secondary">&lt;account-id&gt;</MachineText>,{" "}
          <MachineText color="secondary">&lt;parameter-name&gt;</MachineText> (omit any leading{" "}
          <MachineText color="secondary">/</MachineText> after{" "}
          <MachineText color="secondary">parameter/</MachineText>), and{" "}
          <MachineText color="secondary">&lt;log-group-name&gt;</MachineText> with your resource values,
          then configure <MachineText color="secondary">cw_app_control_parameter</MachineText> and{" "}
          <MachineText color="secondary">cw_app_control_event_window_hours</MachineText> on the test&apos;s
          Settings page.
        </Text>
        <InlineRow>
          <Link href={testRecordHref(ISM_1660_RULE_ID, "settings")} hasUnderline>
            Open ISM-1660 CloudWatch logging Settings
          </Link>
        </InlineRow>
      </ContentStack>
      <CodeBlock
        title={ISM_1660_POLICY_NAME}
        language="json"
        isWrapped
        code={ISM_1660_SCOPED_POLICY}
      />
    </Region>
  );
}

/** The AWS account this workspace reads through a read-only role, its schedule and the latest result of each test. */
export default function AwsConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const toast = useActionToast();
  const headingId = useId();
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
        if (isAuthError(error)) return;
        const code = apiErrorCode(error);
        if (code === "aws_run_in_progress") {
          toast.failed("A run is already in progress");
          refresh();
        } else if (code === "connector_disconnected") {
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
        if (isAuthError(error)) return;
        const disconnectedError = apiErrorCode(error) === "connector_disconnected";
        const message = disconnectedError
          ? "AWS is disconnected"
          : "The schedule could not be saved. Try again.";
        if (disconnectedError) refresh();
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
      },
    });
  }, [mutateSchedule, refresh, setConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("AWS is connected again."),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed("AWS could not be reconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  function verify() {
    setVerifyFailed(null);
    mutateVerify(undefined, {
      onSuccess: (result) => {
        setVerification(result);
        refresh();
      },
      onError: (error) => {
        if (isAuthError(error)) return;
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
        if (isAuthError(error)) return;
        setDisconnectError("AWS could not be disconnected. Try again.");
      },
    });
  }

  if (load.kind === "loading") return <WorkspacePending view="aws" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={AWS_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the AWS account</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => refresh()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={AWS_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="AWS"
          labelledBy={headingId}
          access={access}
          consequence="AWS tests cannot run until the server administrator connects an account through a read-only role. The Prowler report import stays available meanwhile."
        />
        <IdentityCenterScopeRegion />
        <OptionalAppControlPolicyRegion roleName={connection.roleName} />
      </Page>
    );
  }

  const { disconnected, running, schedule, latestRun } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? "Run again" : "Run now";

  const headerActions = (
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
    </>
  );

  const connectionFacts: FactItem[] = [
    {
      label: "Account",
      value: connection.accountId
        ? <MachineText>{connection.accountId}</MachineText>
        : "Not available",
    },
    {
      label: "Schedule",
      value: schedule?.enabled ? intervalText(schedule.intervalHours) : "Off",
    },
    {
      label: "Latest run",
      value: running
        ? <LifecycleText kind="connector_run" state="running" />
        : latestRun ? <DateText value={latestRun.finishedAt} withTime /> : "No run yet",
    },
    {
      label: "Next run",
      value: disconnected
        ? "Stopped"
        : schedule?.enabled && schedule.nextRunAt
          ? <DateText value={schedule.nextRunAt} withTime />
          : "Not scheduled",
    },
    {
      label: "Regions",
      value: regionList(connection.regions),
    },
  ];

  const accessFacts: FactItem[] = [
    {
      label: "Role",
      value: connection.roleName ?? "The server's own credentials",
    },
    ...(verification && verification.missing.length === 0
      ? [{
        label: "Verified Regions",
        value: `${verification.regions.length} Region${verification.regions.length === 1 ? "" : "s"}: ${verification.regions.join(", ")}`,
      }]
      : []),
    ...(verification && verification.notChecked.length > 0
      ? [{
        label: "Opt-in permissions",
        value: `${verification.notChecked.length} not checked yet`,
      }]
      : []),
  ];

  const notice = pageNotice({
    refreshFailure: query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null,
    disconnected,
    verifyFailed,
    verification,
    unreadRegions: latestRun?.unreadRegions ?? [],
  });

  const overlays = (
    <>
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
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect AWS?"
          description="No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later on Connectors."
          actionLabel="Disconnect"
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      )}
    </>
  );

  return (
    <Page
      type="connection"
      mark={AWS_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={notice}
      facts={<Facts placement="page" items={connectionFacts} />}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={running ? "A run is in progress. Results update here when it ends." : undefined}
      >
        <TestsTable
          tests={connection.tests}
          finishedAt={latestRun?.finishedAt ?? null}
        />
      </Region>

      <Region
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
        <Facts placement="page" items={accessFacts} />
        {verification && verification.permissions.length > 0 && (
          <Rows aria-label="AWS permissions">
            {verification.permissions.map((permission) => (
              <ListItem
                key={permission.action}
                label={<MachineText>{permission.action}</MachineText>}
                endContent={(
                  <LifecycleText
                    kind="connector_scope"
                    state={permission.granted ? "granted" : "missing"}
                  />
                )}
              />
            ))}
          </Rows>
        )}
        {verification && verification.notChecked.length > 0 && (
          <Region
            level={3}
            title="Opt-in permissions"
            description="Not checked until their settings are configured on the test's Settings page."
          >
            <Rows aria-label="Opt-in AWS permissions">
              {verification.notChecked.map((permission, index) => (
                <ListItem
                  key={`${permission.action}:${index}`}
                  align="first-line"
                  label={<MachineText>{permission.action}</MachineText>}
                  description={<Text color="secondary">{permission.reason}</Text>}
                  endContent={<LifecycleText kind="connector_scope" state="unchecked" />}
                />
              ))}
            </Rows>
          </Region>
        )}
      </Region>

      <IdentityCenterScopeRegion />

      <OptionalAppControlPolicyRegion roleName={connection.roleName} />
    </Page>
  );
}
