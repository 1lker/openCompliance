import { connectorCount, connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { FailingFinding } from "../evidence/FailingFinding";
import { workspaceHref } from "../routes/paths";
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
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TightStack,
  type FactItem,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { isRoleRestricted } from "../workspace-session/selectors";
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
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const scheduleSubtitleText = () => connectorText("providers.aws.scheduledRunsReadTheAccountAtThisInterval");
const AWS_MARK = { kind: "connector", id: "aws" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };

type VerifyFailure = { title: string; description: string };

/** What a refused Verify connection means, in the words Setup check uses for the same reason. */
function verifyFailure(error: unknown): VerifyFailure {
  const code = apiErrorCode(error);
  switch (code) {
    case "aws_account_mismatch":
      return {
        title: connectorText("providers.aws.theRoleBelongsToAnotherAWSAccount"),
        description: connectorText("providers.aws.theRoleBelongsToAnotherAWSAccountThan"),
      };
    case "aws_regions_unreadable":
      return {
        title: connectorText("providers.aws.theAccountSRegionsCouldNotBeListed"),
        description: connectorText("providers.aws.nothingWasReadGrantTheRoleEc2DescribeRegions"),
      };
    case "aws_region_missing":
      return {
        title: connectorText("providers.aws.noAWSRegionIsSet"),
        description: connectorText("providers.aws.setAWSREGIONARegionInTheAWS"),
      };
    case "aws_assume_role_failed":
      return {
        title: connectorText("providers.aws.theRoleCouldNotBeAssumed"),
        description: connectorText("providers.aws.checkTheTrustedPrincipalTheExternalIDAnd"),
      };
    default:
      return { title: connectorText("providers.aws.theConnectionCouldNotBeVerified"), description: connectorText("providers.aws.tryAgainWorkspaceSettingsNamesTheReason") };
  }
}

function regionList(regions: readonly string[]): string {
  return regions.length === 0 ? connectorText("providers.aws.everyRegionEnabledForTheAccount") : regions.join(", ");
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
      <PageFailure
        kind="refresh"
        title={connectorText("providers.aws.awsDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt}
        onRetry={refreshFailure.retry}
      />
    );
  }
  if (disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title={connectorText("providers.aws.awsIsDisconnected")}
        description={(
          <>
            <Trans ns="evidence-connectors" i18nKey="providers.aws.awsReconnect" components={{ part0: <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> }} />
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
        title={connectorText("providers.aws.missingPermissions", { count: verification.missing.length, amount: connectorCount(verification.missing.length) })}
        description={connectorText("providers.aws.theTestsThatNeedRecordInsufficientEvidenceUntil", { v0: verification.missing.join(", ") })}
      />
    );
  }
  if (unreadRegions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={connectorText("providers.aws.notEveryRegionCouldBeReadInThe")}
        description={connectorText("providers.aws.notReadInTheLastRunResultsThat", { v0: unreadRegions.join(", ") })}
      />
    );
  }
  return undefined;
}

/** A test's line under its name: what its failed check found, otherwise the rule it holds the account to. */
function TestStatement({ access, test }: { access: WorkspaceAccess; test: AwsTest }) {
  const statement = <Text color="secondary">{test.statement}</Text>;
  if (test.latest?.outcome !== "failed") return statement;
  return <FailingFinding access={access} checkId={test.latest.checkId} fallback={statement} />;
}

function TestsTable({
  access,
  tests,
  finishedAt,
}: {
  access: WorkspaceAccess;
  tests: readonly AwsTest[];
  finishedAt: string | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrowColumns: TableColumn<AwsTest>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(1),
      renderCell: (test) => (
        <ItemLines
          lead={<Link href={testHref(test.ruleId)} color="inherit">{test.title}</Link>}
          body={<TestStatement access={access} test={test} />}
        >
          {test.latest && test.latest.unreadRegions.length > 0 && (
            <Text type="supporting" color="secondary">{t("providers.aws.notRead")} {test.latest.unreadRegions.join(", ")}</Text>
          )}
          <InlineRow>
            <CheckResultBadge result={(test.latest?.outcome ?? "not_run") as CheckResult} />
            {test.latest && finishedAt && (
              <Text type="supporting" color="secondary"><DateText value={finishedAt} withTime /></Text>
            )}
            {test.latest && <ActionLink href={evidenceHref(test.latest.checkId)} label={t("providers.common.openCheck2")} />}
          </InlineRow>
        </ItemLines>
      ),
    },
  ];
  const columns: TableColumn<AwsTest>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2.1, { minWidth: 0 }),
      renderCell: (test) => (
        <ItemLines
          lead={<Link href={testHref(test.ruleId)} color="inherit">{test.title}</Link>}
          body={<TestStatement access={access} test={test} />}
        >
          {test.latest && test.latest.unreadRegions.length > 0 && (
            <Text type="supporting" color="secondary">{t("providers.aws.notRead")} {test.latest.unreadRegions.join(", ")}</Text>
          )}
        </ItemLines>
      ),
    },
    {
      key: "result",
      header: t("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (test) => <CheckResultBadge result={(test.latest?.outcome ?? "not_run") as CheckResult} />,
    },
    {
      key: "checked",
      header: t("providers.common.checked"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (test) => (
        test.latest ? (
          <TightStack>
            {finishedAt && <DateText value={finishedAt} withTime />}
            <ActionLink isFlush href={evidenceHref(test.latest.checkId)} label={t("providers.common.openCheck2")} />
          </TightStack>
        ) : (
          <Text color="secondary">{t("providers.common.notRunYet")}</Text>
        )
      ),
    },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.aws.awsTests")}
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
    get label() { return connectorText("providers.aws.approvedAdministratorPrincipals"); },
    get summary() { return connectorText("providers.aws.usersAllowedToHoldAdministratorPermissionSets"); },
  },
  {
    ruleId: "aws-identity-center-leavers-deactivated",
    get label() { return connectorText("providers.aws.leaverGraceDays"); },
    get summary() { return connectorText("providers.aws.daysAfterAnEndDateBeforeAnEnabled"); },
  },
  {
    ruleId: "aws-identity-center-session-duration",
    get label() { return connectorText("providers.aws.maximumSessionDuration"); },
    get summary() { return connectorText("providers.aws.longestAllowedSessionLength1To12Hours"); },
  },
] as const;

function IdentityCenterScopeRegion() {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Region
      level={2}
      title={t("providers.aws.iamIdentity")}
      description={t("providers.aws.connectTheAWSOrganizationsManagementAccountOrA")}
    >
      <Rows aria-label={t("providers.aws.awsIAMIdentityCenterTestSettings")}>
        {IDENTITY_CENTER_SETTINGS.map((item) => (
          <ListItem
            key={item.ruleId}
            href={testRecordHref(item.ruleId, "settings")}
            align="first-line"
            label={item.label}
            description={item.summary}
          />
        ))}
      </Rows>
      <Text as="p" color="secondary">
        <Trans ns="evidence-connectors" i18nKey="providers.aws.mfaHelp" components={{ okta: <TextLink href={views.okta.href}>{views.okta.label}</TextLink>, entra: <TextLink href={views.entra.href}>{views.entra.label}</TextLink>, google: <TextLink href={views["google-workspace"].href}>{views["google-workspace"].label}</TextLink>, evidence: <TextLink href={workspaceHref("evidence", { section: "documents" })}>{null}</TextLink> }} />
      </Text>
    </Region>
  );
}

function OptionalAppControlPolicyRegion({ roleName }: { roleName: string | null }) {
  const { t } = useTranslation("evidence-connectors");
  const targetRole = roleName ?? "OpenComplianceReadOnly";
  return (
    <Region
      level={2}
      title={t("providers.aws.optionalISM1660ApplicationControlLoggingPolicy")}
      description={(
        <>
          <Trans ns="evidence-connectors" i18nKey="providers.aws.loggingPolicy" components={{ code: <MachineText color="secondary">{null}</MachineText>, policy: <MachineText color="secondary">{ISM_1660_POLICY_NAME}</MachineText>, role: <MachineText color="secondary">{targetRole}</MachineText> }} />
        </>
      )}
    >
      <ContentStack>
        <Text as="p" color="secondary">
          <Trans ns="evidence-connectors" i18nKey="providers.aws.loggingSetup" components={{ code: <MachineText color="secondary">{null}</MachineText>, region: <MachineText color="secondary">{t("providers.aws.regionPlaceholder")}</MachineText>, account: <MachineText color="secondary">{t("providers.aws.accountPlaceholder")}</MachineText>, parameter: <MachineText color="secondary">{t("providers.aws.parameterPlaceholder")}</MachineText>, log: <MachineText color="secondary">{t("providers.aws.logPlaceholder")}</MachineText> }} />
        </Text>
        <ActionLink isFlush href={testRecordHref(ISM_1660_RULE_ID, "settings")} label={t("providers.aws.openISM1660CloudWatchLoggingSettings")} />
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
  const removal = useConnectionRemoval(access, "aws");
  const { t } = useTranslation("evidence-connectors");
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
  const credentials = useCredentialChange(access, "aws", Boolean(query.data?.configured && !query.data.disconnected));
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
      toast.done(t("providers.common.runStarted"));
    },
  });
  const runNow = useCallback(function runNow() {
    mutateRun(undefined, {
      onError: (error) => {
        if (isAuthError(error)) return;
        const code = apiErrorCode(error);
        if (code === "aws_run_in_progress") {
          toast.failed(t("providers.common.aRunIsAlreadyInProgress2"));
          refresh();
        } else if (code === "connector_disconnected") {
          toast.failed(t("providers.aws.awsIsDisconnected"));
          refresh();
        } else {
          toast.failed(t("providers.aws.theAWSTestsCouldNotRun"), { retry: runNow });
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
        toast.done(enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const disconnectedError = apiErrorCode(error) === "connector_disconnected";
        const message = disconnectedError
          ? t("providers.aws.awsIsDisconnected")
          : t("providers.common.theScheduleCouldNotBeSavedTryAgain");
        if (disconnectedError) refresh();
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
      },
    });
  }, [mutateSchedule, refresh, setConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.aws.awsIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("providers.aws.awsCouldNotBeReconnectedTryAgain"));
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
        toast.done(t("providers.aws.awsIsDisconnected2"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(t("providers.aws.awsCouldNotBeDisconnectedTryAgain"));
      },
    });
  }

  if (load.kind === "loading") return <WorkspacePending view="aws" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={AWS_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.aws.couldNotLoadTheAWSAccount")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot2")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    const canOpenProwler = access.workspaceId !== "demo" && !isRoleRestricted(access, "prowler-scans");
    return (
      <Page type="connection" mark={AWS_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="aws"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.aws.awsTestsCannotRunUntilAnAccountIs")}
          permissions={(
            <>
              <IdentityCenterScopeRegion />
              <OptionalAppControlPolicyRegion roleName={connection.roleName} />
            </>
          )}
        />
        {canOpenProwler && (
          <Region
            level={2}
            title={t("providers.aws.prowlerAWSReportImport")}
            actions={<ActionLink href={views["prowler-scans"].href} label={t("providers.aws.openProwlerScans")} />}
          >
            <Text color="secondary">{t("providers.aws.importAWSSecurityScanReportsFromProwlerOpen")}</Text>
          </Region>
        )}
      </Page>
    );
  }

  const { disconnected, running, schedule, latestRun } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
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
        label={t("providers.aws.awsConnectionActions")}
        items={[
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: scheduleBusy || disconnected, onClick: openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: scheduleBusy,
              onClick: () => saveSchedule(intervalHours, false, false),
            },
            { type: "divider" as const },
          ] : []),
          ...credentials.items,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
            : [{ label: t("providers.common.disconnect"), variant: "destructive" as const, isDisabled: togglingConnection, onClick: openDisconnect }]),
          ...removal.items(disconnected),
        ]}
      />
    </>
  );

  const connectionFacts: FactItem[] = [
    {
      label: t("providers.common.account"),
      value: connection.accountId
        ? <MachineText>{connection.accountId}</MachineText>
        : t("providers.common.notAvailable"),
    },
    {
      label: t("providers.common.schedule"),
      value: schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off"),
    },
    {
      label: t("providers.common.latestRun"),
      value: running
        ? <LifecycleText kind="connector_run" state="running" />
        : latestRun ? <DateText value={latestRun.finishedAt} withTime /> : t("providers.common.noRunYet"),
    },
    {
      label: t("providers.common.nextRun"),
      value: disconnected
        ? t("providers.common.stopped")
        : schedule?.enabled && schedule.nextRunAt
          ? <DateText value={schedule.nextRunAt} withTime />
          : t("providers.common.notScheduled"),
    },
    {
      label: t("providers.aws.regions"),
      value: regionList(connection.regions),
    },
  ];

  const accessFacts: FactItem[] = [
    {
      label: t("providers.common.role"),
      value: connection.roleName ?? t("providers.aws.theServerSOwnCredentials"),
    },
    ...(verification && verification.missing.length === 0
      ? [{
        label: t("providers.aws.verifiedRegions"),
        value: `${verification.regions.length} Region${verification.regions.length === 1 ? "" : "s"}: ${verification.regions.join(", ")}`,
      }]
      : []),
    ...(verification && verification.notChecked.length > 0
      ? [{
        label: t("providers.aws.optInPermissions"),
        value: t("providers.aws.notCheckedYet", { v0: verification.notChecked.length }),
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
      {credentials.isOpen && <ConnectorConnect provider="aws" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={scheduleOpen}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={scheduleBusy}
          error={scheduleError}
          subtitle={scheduleSubtitleText()}
          onSave={(hours) => saveSchedule(hours, true, true)}
          onClose={() => setScheduleOpen(false)}
        />
      </OverlayPresence>
      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.aws.disconnectAWS")}
          description={t("providers.aws.noNewRunStartsIncludingScheduledRunsEvery")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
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
        isDescriptionShown
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={running ? t("providers.aws.aRunIsInProgressResultsUpdateHere") : undefined}
      >
        <TestsTable
          access={access}
          tests={connection.tests}
          finishedAt={latestRun?.finishedAt ?? null}
        />
      </Region>

      <Region
        title={t("providers.common.access")}
        description={t("providers.aws.openComplianceAssumesAReadOnlyRoleIn")}
        actions={(
          <Button
            label={t("providers.common.verifyConnection")}
            variant="secondary"
            isLoading={verifying}
            isDisabled={verifying || disconnected}
            onClick={verify}
          />
        )}
      >
        <Facts placement="page" items={accessFacts} />
        {verification && verification.permissions.length > 0 && (
          <Rows aria-label={t("providers.aws.awsPermissions")}>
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
            title={t("providers.aws.optInPermissions")}
            description={t("providers.aws.notCheckedUntilTheirSettingsAreConfiguredOn")}
          >
            <Rows aria-label={t("providers.aws.optInAWSPermissions")}>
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
