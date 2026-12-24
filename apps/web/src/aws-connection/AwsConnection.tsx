import { ConnectorHelpRegion } from "../ui/layout/ConnectorHelp";
import { ConnectorOutcome, ConnectorTestGroups } from "../connectors/ConnectorResults";
import { providerDisplay } from "../connectors/providerDisplay";
import { OutcomeBody } from "../ui/layout/OutcomePanel";
import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { useCredentialChange } from "../connectors/connectionMenu";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  FoldedRows,
  ListRow,
  MachineText,
  PageFailure,
  Region,
  Rows,
  type FactItem,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { isRoleRestricted } from "../workspace-session/selectors";
import { ISM_1660_POLICY_NAME, ISM_1660_RULE_ID, ISM_1660_SCOPED_POLICY } from "./ism1660Policy";
import { awsConnectionKeys, awsRunRefetchInterval } from "./queries";
import AccountsRegion from "./AccountsRegion";
import AccountDrawer from "./AccountDrawer";
import FindAccountsDrawer from "./FindAccountsDrawer";
import { accountName, testRow, unreadReason, unreadRegions } from "./accounts";
import {
  loadAwsConnection,
  removeAwsAccount,
  runAwsTests,
  scheduleAwsTests,
  verifyAwsConnection,
  type AwsAccount,
  type AwsConnection as Connection,
  type AwsVerification,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";
import { CountedRows } from "../connectors/countedRows";

const scheduleSubtitleText = () => connectorText("providers.aws.scheduledRunsReadTheAccountAtThisInterval");
type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };

type VerifyFailure = { title: string; description: string };

/**
 * What a refused Verify connection means, in the words Setup check uses for the same reason. An added account is not in
 * the settings Setup check reads, so its refusal names the account and what to change on its role.
 */
function verifyFailure(error: unknown, added: AwsAccount | null): VerifyFailure {
  const code = apiErrorCode(error);
  if (added && code === "aws_assume_role_failed") {
    return { title: accountName(added), description: connectorText("providers.aws.accounts.roleRefused") };
  }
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

/** The one notice the page shows (DESIGN.md pattern 18), most pressing first. */
function pageNotice({
  refreshFailure,
  verifyFailed,
  verification,
}: {
  refreshFailure: { loadedAt: string; retry: () => void } | null;
  verifyFailed: VerifyFailure | null;
  verification: AwsVerification | null;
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
  return undefined;
}

/** A test's line under its name: what its failed check found, otherwise the rule it holds the account to. */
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
          <ListRow
            key={item.ruleId}
            href={testRecordHref(item.ruleId, "settings")}
            title={item.label}
            body={<Text color="secondary" type="supporting">{item.summary}</Text>}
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
    <ConnectorHelpRegion
      title={t("providers.aws.optionalISM1660ApplicationControlLoggingPolicy")}
      notes={(
        <ContentStack>
          <Text color="secondary">
            <Trans ns="evidence-connectors" i18nKey="providers.aws.loggingPolicy" components={{ code: <MachineText color="secondary">{null}</MachineText>, policy: <MachineText color="secondary">{ISM_1660_POLICY_NAME}</MachineText>, role: <MachineText color="secondary">{targetRole}</MachineText> }} />
          </Text>
          <Text as="p" color="secondary">
            <Trans ns="evidence-connectors" i18nKey="providers.aws.loggingSetup" components={{ code: <MachineText color="secondary">{null}</MachineText>, region: <MachineText color="secondary">{t("providers.aws.regionPlaceholder")}</MachineText>, account: <MachineText color="secondary">{t("providers.aws.accountPlaceholder")}</MachineText>, parameter: <MachineText color="secondary">{t("providers.aws.parameterPlaceholder")}</MachineText>, log: <MachineText color="secondary">{t("providers.aws.logPlaceholder")}</MachineText> }} />
          </Text>
        </ContentStack>
      )}
    >
      <ActionLink isFlush href={testRecordHref(ISM_1660_RULE_ID, "settings")} label={t("providers.aws.openISM1660CloudWatchLoggingSettings")} />
      <FoldedRows label={t("providers.aws.policyText")}>
        <CodeBlock
          title={ISM_1660_POLICY_NAME}
          language="json"
          isWrapped
          code={ISM_1660_SCOPED_POLICY}
        />
      </FoldedRows>
    </ConnectorHelpRegion>
  );
}

/** The AWS accounts this workspace reads, each through its own read-only role, the schedule and the latest result of each test. */
export default function AwsConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "aws");
  const { t } = useTranslation("evidence-connectors");
  const toast = useActionToast();
  const [verification, setVerification] = useState<AwsVerification | null>(null);
  const [verifyFailed, setVerifyFailed] = useState<VerifyFailure | null>(null);
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const [addingAccount, setAddingAccount] = useState(false);
  const [findingAccounts, setFindingAccounts] = useState(false);
  const [editingAccount, setEditingAccount] = useState<AwsAccount | null>(null);
  const [removing, setRemoving] = useState<AwsAccount | null>(null);
  const [removeError, setRemoveError] = useState("");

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
  const { mutate: mutateVerify, isPending: verifying } = useMutation({
    mutationFn: (account: AwsAccount | null) => verifyAwsConnection(access, account?.accountId),
  });
  const { mutate: mutateRemoval, isPending: removingAccount } = useMutation({
    mutationFn: (account: AwsAccount) => removeAwsAccount(access, account.accountId),
  });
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

  /** Verifies the connection's own account, or one added account from its row. */
  function verify(added: AwsAccount | null) {
    setVerifyFailed(null);
    mutateVerify(added, {
      onSuccess: (result) => {
        setVerification(result);
        if (added && result.missing.length === 0) {
          toast.done(t("providers.aws.accounts.verified", { name: accountName(added) }));
        }
        refresh();
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setVerification(null);
        setVerifyFailed(verifyFailure(error, added));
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

  function confirmRemoval(account: AwsAccount) {
    setRemoveError("");
    mutateRemoval(account, {
      onSuccess: (connection) => {
        setConnection(connection);
        setRemoving(null);
        setVerification((current) => (current?.accountId === account.accountId ? null : current));
        setVerifyFailed(null);
        toast.done(t("providers.aws.accounts.removed"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setRemoveError(t("providers.aws.accounts.removeFailed"));
      },
    });
  }

  if (load.kind === "loading") return <WorkspacePending view="aws" />;
  if (load.kind === "error") {
    return (
      <ConnectorScreen
        provider="aws"
        failure={{
          title: t("providers.aws.couldNotLoadTheAWSAccount"),
          description: t("providers.common.theConnectionAndTheLatestResultsCouldNot2"),
          onRetry: () => refresh(),
        }}
      />
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    const canOpenProwler = access.workspaceId !== "demo" && !isRoleRestricted(access, "prowler-scans");
    return (
      <ConnectorScreen
        provider="aws"
        setup={{
          access,
          consequence: t("providers.aws.awsTestsCannotRunUntilAnAccountIs"),
          permissions: (
            <>
              <IdentityCenterScopeRegion />
              <OptionalAppControlPolicyRegion roleName={connection.roleName} />
            </>
          ),
        }}
      >
        {canOpenProwler && (
          <Region
            level={2}
            title={t("providers.aws.prowlerAWSReportImport")}
            actions={<ActionLink href={views["prowler-scans"].href} label={t("providers.aws.openProwlerScans")} />}
          >
            <Text color="secondary">{t("providers.aws.importAWSSecurityScanReportsFromProwlerOpen")}</Text>
          </Region>
        )}
      </ConnectorScreen>
    );
  }

  const { accounts, disconnected, running, schedule, latestRun } = connection;
  const several = accounts.length > 1;
  // Access shows the account verified last, the connection's own until then.
  const verified = accounts.find((account) => account.accountId === verification?.accountId) ?? accounts.at(0);
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const addAccount = () => {
    toast.clearFailures();
    setAddingAccount(true);
  };
  const findAccounts = () => {
    toast.clearFailures();
    setFindingAccounts(true);
  };
  /** Adding the first account turns on a schedule nobody had set. */
  const startedInterval = (next: Connection) =>
    !scheduleOn && next.schedule?.enabled ? intervalText(next.schedule.intervalHours) : null;
  const headerActions: ConnectorActions = {
    label: t("providers.aws.awsConnectionActions"),
    primary: {
      label: runLabel,
      loading: starting || running,
      disabled: starting || running || disconnected,
      start: runNow,
    },
    schedule: {
      enabled: scheduleOn,
      editDisabled: scheduleBusy || disconnected,
      disableDisabled: scheduleBusy,
      edit: openSchedule,
      disable: () => saveSchedule(intervalHours, false, false),
    },
    beforeSchedule: disconnected ? [] : [
      { label: t("providers.aws.accounts.find.title"), onClick: findAccounts },
      { label: t("providers.aws.accounts.add"), onClick: addAccount },
      { type: "divider" },
    ],
    items: credentials.items,
    lifecycle: {
      disconnected,
      busy: togglingConnection,
      reconnect,
      confirmDisconnect: openDisconnect,
      removal: removal.items(disconnected),
    },
  };

  const connectionFacts: FactItem[] = [
    several ? { label: t("providers.aws.accounts.title"), value: connectorCount(accounts.length) } : {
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
  ];

  const accessFacts: FactItem[] = [
    ...(several && verified ? [{ label: t("providers.common.account"), value: accountName(verified) }] : []),
    {
      label: t("providers.common.role"),
      value: verified?.roleName ?? t("providers.aws.theServerSOwnCredentials"),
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

  const unread = accounts.filter((account) => unreadReason(account) !== null);
  const lastRunFailed = accounts.length > 0 && unread.length === accounts.length;
  const testRows = connection.tests.map((test) => testRow(test, connection));
  const notice = pageNotice({
    refreshFailure: query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null,
    verifyFailed: disconnected ? null : verifyFailed,
    verification: disconnected ? null : verification,
  });

  const overlays = (
    <>
      {credentials.dialog}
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
      <OverlayPresence value={addingAccount}>
        <AccountDrawer
          access={access}
          onClose={() => setAddingAccount(false)}
          onSaved={(next) => {
            setConnection(next);
            setAddingAccount(false);
            const interval = startedInterval(next);
            toast.done(interval
              ? t("providers.aws.accounts.addedAndScheduled", { interval })
              : t("providers.aws.accounts.added"));
          }}
        />
      </OverlayPresence>
      <OverlayPresence value={findingAccounts}>
        <FindAccountsDrawer
          access={access}
          startedInterval={startedInterval}
          onClose={() => setFindingAccounts(false)}
          onConnection={setConnection}
          onAdded={(next, count) => {
            setConnection(next);
            setFindingAccounts(false);
            const interval = startedInterval(next);
            const amount = connectorCount(count);
            toast.done(interval
              ? t("providers.aws.accounts.find.addedAndScheduled", { count, amount, interval })
              : t("providers.aws.accounts.find.added", { count, amount }));
          }}
        />
      </OverlayPresence>
      <OverlayPresence value={editingAccount}>
        {(account) => (
          <AccountDrawer
            access={access}
            account={account}
            onClose={() => setEditingAccount(null)}
            onSaved={(next) => {
              setConnection(next);
              setEditingAccount(null);
              toast.done(t("providers.aws.accounts.saved"));
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={removing}>
        {(account) => (
          <ConfirmDialog
            onClose={() => setRemoving(null)}
            title={t("providers.aws.accounts.removeTitle", { name: accountName(account) })}
            description={t("providers.aws.accounts.removeHint")}
            actionLabel={t("providers.aws.accounts.remove")}
            isBusy={removingAccount}
            error={removeError || undefined}
            onConfirm={() => confirmRemoval(account)}
          />
        )}
      </OverlayPresence>
    </>
  );

  // An account no run could read in full comes before the tests it holds back; accounts in order follow them.
  const isEveryAccountRead = accounts.every((account) => account.latestRun?.complete);
  const accountsRegion = (
    <AccountsRegion
      accounts={accounts}
      disconnected={disconnected}
      busy={verifying || removingAccount}
      onAdd={addAccount}
      onFind={findAccounts}
      onEdit={(account) => {
        toast.clearFailures();
        setEditingAccount(account);
      }}
      onVerify={(account) => verify(account.addedAt ? account : null)}
      onRemove={(account) => {
        toast.clearFailures();
        setRemoveError("");
        setRemoving(account);
      }}
    />
  );

  return (
    <ConnectorScreen
      provider="aws"
      health={disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={notice}
      facts={<Facts placement="page" items={connectionFacts} />}
      overlays={overlays}
    >
      <CountedRows rows={testRows} disconnected={disconnected}>{(rows) => (<>
      <ConnectorOutcome
        rows={rows}
        reads={{
          name: providerDisplay.aws.label,
          disconnected,
          running,
          lastRunFailed,
          failureReason: unread[0] && (unread[0].latestRun?.failure === "assume_role_failed" ? t("providers.aws.accounts.roleRefused") : unreadReason(unread[0])),
          gap: unread.length > 0
            ? t("providers.aws.accounts.gap", { count: unread.length, amount: connectorCount(unread.length), total: connectorCount(accounts.length) })
            : unreadRegions(accounts) ? t("providers.aws.accounts.gapRegions") : null,
          nextRunAt: schedule?.enabled ? schedule.nextRunAt ?? null : null,
        }}
      />
      <OutcomeBody>
      {!isEveryAccountRead || latestRun === null ? accountsRegion : null}

      <ConnectorTestGroups
        rows={rows}
        // When no account could be read, the opening sentence says why once for every test.
        reasonOf={lastRunFailed ? () => null : undefined}
      />
      {isEveryAccountRead && latestRun !== null ? accountsRegion : null}

      <Region
        title={t("providers.common.access")}
        description={t("providers.aws.openComplianceAssumesAReadOnlyRoleIn")}
        actions={(
          <Button
            label={t("providers.common.verifyConnection")}
            variant="secondary"
            isLoading={verifying}
            isDisabled={verifying || disconnected}
            onClick={() => verify(null)}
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
      </OutcomeBody>
      </>)}</CountedRows>
    </ConnectorScreen>
  );
}
