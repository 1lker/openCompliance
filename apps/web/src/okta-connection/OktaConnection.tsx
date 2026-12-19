import { connectorCount, connectorText } from "../connectors/connectorText";
import { TestResultCell } from "../ui/status/TestResultCell";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { TimedExcludeDrawer } from "../connectors/TimedExcludeDrawer";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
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
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { oktaConnectionKeys, oktaRunRefetchInterval } from "./queries";
import {
  decideOktaRoster,
  loadOktaConnection,
  runOktaCheck,
  scheduleOktaCheck,
  type OktaAccountResult as Account,
  type OktaConnection as Connection,
  type OktaRosterChange,
  type OktaRosterEntry,
  type OktaRun,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const OKTA_MARK = { kind: "connector", id: "okta" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type Exclusion = { reason: string; expiresOn: string };
type RosterDecision = { account: Account; change: OktaRosterChange; exclusion?: Exclusion };
type ScheduleChange = { intervalHours: number; enabled: boolean };

const ADMIN_MFA_RULE_ID = "okta.admin-mfa";
const adminMfaTitleText = () => connectorText("providers.common.administratorMultiFactorAuthentication");

const COVERAGE_KINDS: Record<OktaRun["receipt"]["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

type OktaTestRow = {
  ruleId: string;
  title: string;
  run: OktaRun | null;
};

/** Why a run read nothing, in the words the setup guide uses. */
const FAILURES: Record<NonNullable<OktaRun["failure"]>, { title: string; description: string }> = {
  key_unreadable: {
    get title() { return connectorText("providers.okta.thePrivateKeyCouldNotBeRead"); },
    get description() { return connectorText("providers.okta.nothingWasReadCheckThatOPENCOMPLIANCEOKTA"); },
  },
  key_refused: {
    get title() { return connectorText("providers.okta.oktaRefusedTheServiceAppSKey"); },
    get description() { return connectorText("providers.okta.nothingWasReadTheKeyMayHaveExpired2"); },
  },
  no_scope: {
    get title() { return connectorText("providers.okta.oktaGrantedNoneOfTheScopes"); },
    get description() { return connectorText("providers.okta.nothingWasReadASuperAdministratorGrantsThe"); },
  },
  unavailable: {
    get title() { return connectorText("providers.okta.oktaCouldNotBeReached"); },
    get description() { return connectorText("providers.okta.nothingWasReadRunAgainConnectionHealthShows2"); },
  },
};

/** Okta's own names for the standard admin roles; a custom role keeps the label Okta gives it. */
const ROLE_NAMES: Record<string, string> = {
  get SUPER_ADMIN() { return connectorText("providers.okta.superAdministrator"); },
  get ORG_ADMIN() { return connectorText("providers.okta.organizationAdministrator"); },
  get APP_ADMIN() { return connectorText("providers.okta.applicationAdministrator"); },
  get USER_ADMIN() { return connectorText("providers.okta.groupAdministrator"); },
  get HELP_DESK_ADMIN() { return connectorText("providers.okta.helpDeskAdministrator"); },
  get READ_ONLY_ADMIN() { return connectorText("providers.okta.readOnlyAdministrator"); },
  get MOBILE_ADMIN() { return connectorText("providers.okta.mobileAdministrator"); },
  get API_ACCESS_MANAGEMENT_ADMIN() { return connectorText("providers.okta.apiAccessManagementAdministrator"); },
  get REPORT_ADMIN() { return connectorText("providers.okta.reportAdministrator"); },
  get GROUP_MEMBERSHIP_ADMIN() { return connectorText("providers.okta.groupMembershipAdministrator"); },
  get ACCESS_CERTIFICATIONS_ADMIN() { return connectorText("providers.okta.accessCertificationsAdministrator"); },
  get ACCESS_REQUESTS_ADMIN() { return connectorText("providers.okta.accessRequestsAdministrator"); },
};

/** Okta's factor types as its Admin Console names them. */
const FACTOR_NAMES: Record<string, string> = {
  get push() { return connectorText("providers.okta.oktaVerifyPush"); },
  get signed_nonce() { return connectorText("providers.okta.oktaFastPass"); },
  get "token:software:totp"() { return connectorText("providers.okta.authenticatorAppCode"); },
  get "token:hotp"() { return connectorText("providers.okta.hardwareCode"); },
  get "token:hardware"() { return connectorText("providers.okta.hardwareToken"); },
  get token() { return connectorText("providers.okta.rsaOrSymantecToken"); },
  get webauthn() { return connectorText("providers.okta.securityKeyOrBiometric"); },
  get u2f() { return connectorText("providers.okta.securityKey"); },
  get web() { return connectorText("providers.okta.duo"); },
  get sms() { return connectorText("providers.okta.sms"); },
  get call() { return connectorText("providers.okta.voiceCall"); },
  get email() { return connectorText("providers.okta.email"); },
  get question() { return connectorText("providers.okta.securityQuestion"); },
};

function roleNames(account: Account): string {
  const names = account.roles.map((role) => {
    const name = ROLE_NAMES[role.roleType] ?? role.label ?? role.roleType;
    return role.groupId ? connectorText("providers.okta.throughAGroup", { v0: name }) : name;
  });
  return [...new Set(names)].join(", ");
}

function accountName(account: Account): string {
  return account.login ?? connectorText("providers.okta.accountNotRead");
}

/** An account the run listed without evaluating it has no enrollment, enforcement or result of its own. */
function NotEvaluated() {
  const { t } = useTranslation("evidence-connectors");
  return <Text type="supporting" color="secondary">{t("providers.common.notEvaluated")}</Text>;
}

/** Factor types Okta lists that never enroll an account: an active one is not what enrolled it. */
const UNCOUNTED_FACTOR_TYPES: ReadonlySet<string> = new Set(["email", "question"]);

/** A factor type that proves possession of a device or key, or reaches the person by SMS or voice call. */
function countsAsEnrolled(type: string): boolean {
  return Object.hasOwn(FACTOR_NAMES, type) && !UNCOUNTED_FACTOR_TYPES.has(type);
}

/** What the enrollment cell says beside its state. */
function enrollmentDetail(account: Account): string {
  if (account.enrollment === "undetermined") return connectorText("providers.okta.oktaListsAnAuthenticatorButNoFactorThat");
  if (account.smsOrVoiceOnly) return connectorText("providers.okta.smsOrVoiceOnly");
  const factors = account.factorTypes.map((type) => FACTOR_NAMES[type] ?? type);
  if (account.enrollment === "enrolled") {
    // Identity Engine can enroll an account through authenticators its factor list does not show: a phone beside another one.
    return account.factorTypes.some(countsAsEnrolled) ? factors.join(", ") : connectorText("providers.okta.phoneAndAnotherAuthenticator");
  }
  return factors.length > 0 ? factors.join(", ") : connectorText("providers.okta.passwordOnly");
}

function EnrollmentCell({ account }: { account: Account }) {
  if (!account.enrollment) return <NotEvaluated />;
  return <LifecycleText kind="okta_enrollment" state={account.enrollment} detail={enrollmentDetail(account)} />;
}

function EnforcementCell({ account }: { account: Account }) {
  const { t } = useTranslation("evidence-connectors");
  if (!account.enforcement) return <NotEvaluated />;
  const rule = account.appliedRuleName ? t("providers.okta.rule", { v0: account.appliedRuleName }) : undefined;
  return (
    <LifecycleText kind="okta_enforcement" state={account.enforcement}
      detail={account.enforcement === "undetermined" ? rule ?? t("providers.okta.noAdminConsoleRuleDecidesIt") : rule} />
  );
}

function ResultCell({ account }: { account: Account }) {
  return account.outcome ? <CheckResultBadge result={account.outcome} /> : <NotEvaluated />;
}

/** Why an account is listed without being evaluated. */
function StandingText({ account }: { account: Account }) {
  const { t } = useTranslation("evidence-connectors");
  switch (account.standing) {
    case "deactivated":
    case "suspended":
      return <LifecycleText kind="okta_standing" state={account.standing} detail={t("providers.okta.listedNotCounted")} />;
    case "excluded":
      return (
        <LifecycleText kind="okta_standing" state="excluded"
          detail={account.exclusion ? <>{t("providers.okta.until")} <DateText value={account.exclusion.expiresOn} />: {account.exclusion.reason}</> : undefined} />
      );
    case "outside_roster":
      return <LifecycleText kind="okta_standing" state="outside_roster" detail={t("providers.okta.addItToTheRosterOrExcludeIt")} />;
    case "unread":
      return <LifecycleText kind="okta_standing" state="unread" detail={t("providers.okta.oktaReturnedNoAccount")} />;
    default:
      return null;
  }
}

/** The operator's current decision for an account, which applies from the next run. */
function decisionText(entry: OktaRosterEntry | undefined): ReactNode {
  if (!entry) return connectorText("providers.okta.notDecided");
  if (entry.decision === "expected") return connectorText("providers.okta.inTheRoster");
  return <>{connectorText("providers.okta.excluded2")}{entry.expiresOn && <> {connectorText("providers.okta.until2")} <DateText value={entry.expiresOn} /></>}</>;
}

/** The decision, only when it differs from where the latest run left the account. */
function pendingDecision(account: Account, entry: OktaRosterEntry | undefined): ReactNode {
  const unchanged = account.standing === "excluded"
    ? entry?.decision === "excluded" && entry.expiresOn === account.exclusion?.expiresOn
    : account.standing === "outside_roster" ? !entry : entry?.decision === "expected";
  return unchanged ? null : decisionText(entry);
}

/** One supporting line of facts, separated by dots; nothing when there is no fact. */
function SupportingLine({ facts }: { facts: readonly ReactNode[] }) {
  const shown = facts.filter(Boolean);
  if (shown.length === 0) return null;
  return (
    <Text type="supporting" color="secondary">
      {shown.map((fact, index) => <Fragment key={index}>{index > 0 && " · "}{fact}</Fragment>)}
    </Text>
  );
}

function decisionItems(entry: OktaRosterEntry | undefined, decide: (change: OktaRosterChange) => void) {
  const add = { label: connectorText("providers.okta.addToRoster"), onClick: () => decide("expected") };
  const exclude = { label: connectorText("providers.okta.exclude"), onClick: () => decide("excluded") };
  if (!entry) return [add, exclude];
  return entry.decision === "expected"
    ? [exclude, { label: connectorText("providers.okta.removeFromRoster"), onClick: () => decide("removed") }]
    : [add, { label: connectorText("providers.okta.changeExclusion"), onClick: () => decide("excluded") }, { label: connectorText("providers.okta.endExclusion"), onClick: () => decide("removed") }];
}

function partText(part: { satisfied: number; total: number }, word: string): string {
  return connectorText("providers.common.of", { v0: connectorCount(part.satisfied), v1: connectorCount(part.total), v2: word });
}

function OktaTestsTable({ run, running }: { run: OktaRun | null; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const rows: OktaTestRow[] = [{ ruleId: ADMIN_MFA_RULE_ID, title: adminMfaTitleText(), run }];
  const resultCell = (row: OktaTestRow) => {
    if (!row.run) return <CheckResultBadge result="not_run" />;
    return <TestResultCell result={row.run.outcome} coverage={COVERAGE_KINDS[row.run.receipt.assessment.coverage]} />;
  };
  // Why the result is short of decided, under the test's title (one chip in the result column).
  const reasonLine = (row: OktaTestRow) => {
    const reasons = row.run?.receipt.assessment.coverageReasons ?? [];
    return reasons.length > 0 ? <Text type="supporting" color="secondary">{reasonText(reasons)}</Text> : null;
  };
  const checkedTime = (row: OktaTestRow) => (
    row.run
      ? <DateText value={row.run.finishedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );
  const checkedCell = (row: OktaTestRow) => (
    row.run ? (
      <TextLink href={evidenceHref(row.run.checkId)}><DateText value={row.run.finishedAt} withTime /><VisuallyHidden>{` · ${t("providers.common.openCheck")}`}</VisuallyHidden></TextLink>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );
  const narrowColumns: TableColumn<OktaTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {reasonLine(row)}
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.run && <ActionLink href={evidenceHref(row.run.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<OktaTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {reasonLine(row)}
        </TightStack>
      ),
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.okta.oktaTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AccountsTable({ accounts, differences, roster, busy, onDecide }: {
  accounts: readonly Account[];
  differences: readonly { userId: string; kind: string }[];
  roster: readonly OktaRosterEntry[];
  busy: boolean;
  onDecide: (account: Account, change: OktaRosterChange) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const entries = new Map(roster.map((entry) => [entry.userId, entry]));
  // Only a run that listed the roles can say an account holds none.
  const holdsNoRole = new Set(differences.filter((difference) => difference.kind === "removed").map((difference) => difference.userId));
  const name = (account: Account) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={accountName(account)} /></Text>
      <SupportingLine facts={[roleNames(account) || (holdsNoRole.has(account.userId) && t("providers.okta.noAdminRole")), pendingDecision(account, entries.get(account.userId))]} />
      <StandingText account={account} />
    </TightStack>
  );
  const menu = (account: Account) => (
    <MoreMenu label={t("providers.okta.rosterActionsFor", { v0: accountName(account) })} alignment="end" isDisabled={busy}
      items={decisionItems(entries.get(account.userId), (change) => onDecide(account, change))} />
  );
  const narrowColumns: TableColumn<Account>[] = [{
    key: "userId",
    header: t("providers.common.administrator"),
    width: proportional(1),
    renderCell: (account) => (
      <TightStack>
        <InlineRow justify="between" vAlign="start">
          {name(account)}
          {menu(account)}
        </InlineRow>
        {account.standing === "evaluated" && (
          <>
            <EnrollmentCell account={account} />
            <EnforcementCell account={account} />
            <ResultCell account={account} />
          </>
        )}
      </TightStack>
    ),
  }];
  const columns: TableColumn<Account>[] = [
    { key: "userId", header: t("providers.common.administrator"), width: proportional(1.6), renderCell: name },
    { key: "enrollment", header: t("providers.okta.enrollment"), renderCell: (account) => <EnrollmentCell account={account} /> },
    { key: "enforcement", header: t("providers.okta.enforcement"), renderCell: (account) => <EnforcementCell account={account} /> },
    { key: "outcome", header: t("providers.common.result"), renderCell: (account) => <ResultCell account={account} /> },
    { key: "actions", header: <VisuallyHidden>{t("providers.okta.actions")}</VisuallyHidden>, width: pixel(72), renderCell: menu },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.okta.oktaAdministrators")}
      data={accounts}
      idKey="userId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * The one notice the page shows, the most pressing first: a refresh that failed and left the
 * last result on screen, a disconnected connection, a run that read nothing, a scope Okta did
 * not grant, then administrators who differ from the roster.
 */
function PageNotice({ connection, failure, missing, differences, refreshFailure }: {
  connection: Connection;
  failure: { title: string; description: string } | null;
  missing: readonly string[];
  differences: number;
  /** When the result on screen was loaded, and the way to read it again. */
  refreshFailure: { loadedAt: string; retry: () => void } | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.okta.oktaDataCouldNotBeRefreshed")}
        description={<>{t("providers.okta.showingResultsLoadedAt")} <DateText value={refreshFailure.loadedAt} withTime />.</>}
        onRetry={refreshFailure.retry}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner status="warning" role="status" title={t("providers.okta.oktaIsDisconnected")}
        description={<Text>{t("providers.okta.scheduledRunsAreStoppedAndEarlierResultsStay8")} <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunTheCheckAgain")}</Text>} />
    );
  }
  if (failure) return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  if (missing.length > 0) {
    return (
      <Banner status="warning" role="status" title={t("providers.okta.oktaDidNotGrant", { v0: missing.join(", ") })}
        description={t("providers.okta.thePartsOfTheCheckThatNeedIt")} />
    );
  }
  if (differences > 0) {
    return (
      <Banner status="warning" role="status"
        title={t("providers.okta.administratorFromTheRoster", { count: differences, amount: connectorCount(differences) })}
        description={t("providers.okta.aRunNeverPassesWhileADifferenceIs")} />
    );
  }
  return null;
}

/** The Okta org this workspace reads through an API service app, its tests, administrators and access. */
export default function OktaConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "okta");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [excluding, setExcluding] = useState<Account | null>(null);
  const [excludeError, setExcludeError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: oktaConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadOktaConnection(access, signal),
    refetchInterval: (current) => oktaRunRefetchInterval(current.state.data),
  });
  const credentials = useCredentialChange(access, "okta", Boolean(query.data?.configured && !query.data.disconnected));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };
  /** A started run and a roster decision return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => queryClient.setQueryData(oktaConnectionKeys.connection(access), connection),
    [access, queryClient],
  );
  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: oktaConnectionKeys.connection(access), exact: true }),
    [access, queryClient],
  );
  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runOktaCheck(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleOktaCheck(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: recordDecision, isPending: deciding } = useMutation({
    mutationFn: ({ account, change, exclusion }: RosterDecision) => decideOktaRoster(access, account.userId, change, exclusion),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "okta", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done(t("providers.common.runStarted")),
      onError: (error) => {
        // An ended session or a refusal goes to the sign-in or the refusal through the query client's session scope.
        if (isAuthError(error)) return;
        if (error instanceof ApiError && (error.code === "okta_run_in_progress" || error.code === "connector_disconnected")) {
          toast.failed(error.code === "okta_run_in_progress" ? t("providers.common.aRunIsAlreadyInProgress2") : t("providers.okta.oktaIsDisconnected"));
          refresh();
        } else {
          toast.failed(t("providers.okta.theOktaCheckCouldNotRun"), { retry: runNow });
        }
      },
    });
  }, [startRun, refresh, toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  /** Saves the schedule on or off. The dialog shows its own failure; Disable schedule has no form, so a toast says it. */
  const changeSchedule = useCallback((change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    saveSchedule(change, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(change.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = error instanceof ApiError && error.code === "connector_disconnected"
          ? t("providers.okta.oktaIsDisconnected") : t("providers.common.theScheduleCouldNotBeSavedTryAgain");
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refresh();
      },
    });
  }, [saveSchedule, toast, refresh]);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    mutateConnection(false, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done(t("providers.okta.oktaIsDisconnected2"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(t("providers.okta.oktaCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.okta.oktaIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("providers.okta.oktaCouldNotBeReconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  function decide(account: Account, change: OktaRosterChange, exclusion?: Exclusion) {
    if (change === "excluded" && !exclusion) {
      setExcludeError("");
      setExcluding(account);
      return;
    }
    setExcludeError("");
    recordDecision({ account, change, exclusion }, {
      onSuccess: () => {
        setExcluding(null);
        toast.done(change === "expected" ? connectorText("providers.okta.addedToTheRoster") : change === "excluded" ? connectorText("providers.okta.excluded2") : connectorText("providers.okta.removedFromTheRoster"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        if (exclusion) setExcludeError(connectorText("providers.okta.theExclusionCouldNotBeSavedTryAgain"));
        else toast.failed(connectorText("providers.okta.theRosterCouldNotBeChangedTryAgain"));
        refresh();
      },
    });
  }

  if (load.kind === "loading") return <WorkspacePending view="okta" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={OKTA_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.okta.couldNotLoadTheOktaConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultCouldNot")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={OKTA_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="okta"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.okta.theAdministratorMultiFactorCheckCannotRunUntil")}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  // DESIGN.md pattern 18: Run now before the first run, Run again after it.
  const runLabel = connection.latestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label={t("providers.common.enableSchedule")} variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
      )}
      <Button label={runLabel} variant="secondary" isLoading={starting || running}
        isDisabled={starting || running || disconnected} onClick={runNow} />
      <PageHeaderMenu label={t("providers.okta.oktaConnectionActions")} items={[
        ...(scheduleOn ? [
          { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
          {
            label: t("providers.common.disableSchedule"), isDisabled: savingSchedule,
            onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
          },
          { type: "divider" as const },
        ] : []),
        ...credentials.items,
        { type: "divider" as const },
        ...(disconnected
          ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
          : [{
            label: t("providers.common.disconnect"), variant: "destructive" as const, isDisabled: togglingConnection,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          }]),
        ...removal.items(disconnected),
      ]} />
    </>
  );

  const run = connection.latestRun;
  const assessment = run?.receipt.assessment;
  const missing = run?.receipt.inputs.missingScopes ?? [];
  const failure = run?.failure ? FAILURES[run.failure] : null;
  const differences = assessment?.differences.length ?? 0;

  const notice = (
    <PageNotice connection={connection} failure={failure} missing={missing} differences={differences}
      refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null} />
  );

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.okta.org")}>
          {connection.org ? <MachineText>{connection.org}</MachineText> : t("providers.common.notAvailable")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {connection.schedule?.enabled ? intervalText(connection.schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {connection.running ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun ? <DateText value={connection.latestRun.finishedAt} withTime /> : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : connection.disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider="okta" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          subtitle={t("providers.okta.scheduledRunsReadTheOrgAtThisInterval")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.okta.disconnectOkta")}
          description={t("providers.common.noNewRunStartsIncludingScheduledRunsEvery")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>

      <OverlayPresence value={excluding}>
        {(activeAccount) => {
          const current = connection.roster.find((entry) => entry.userId === activeAccount.userId);
          return (
            <TimedExcludeDrawer
              key={activeAccount.userId}
              isOpen
              editing={current?.decision === "excluded"}
              initialReason={current?.decision === "excluded" ? (current.reason ?? "") : ""}
              initialExpiresOn={current?.decision === "excluded" ? (current.expiresOn ?? "") : ""}
              subtitle={t("providers.okta.theAccountIsListedWithYourReasonIn")}
              busy={deciding}
              error={excludeError}
              subject={(
                <TightStack>
                  <Text weight="semibold">{accountName(activeAccount)}</Text>
                  <Text type="supporting" color="secondary">{roleNames(activeAccount)}</Text>
                </TightStack>
              )}
              onSave={(reason, expiresOn) => decide(activeAccount, "excluded", { reason, expiresOn })}
              onClose={() => setExcluding(null)}
            />
          );
        }}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="connection"
      mark={OKTA_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <Region title={t("providers.common.tests")}
        isDescriptionShown
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={run === null
          ? running
            ? t("providers.okta.theFirstRunIsInProgressTheResult")
            : scheduleOn
              ? t("providers.okta.noResultYetTheFirstScheduledRunRecords3")
              : t("providers.okta.noResultYetRunNowOrEnableThe4")
          : t("providers.okta.theLatestResultForTheOrgOpenThe")}>
        <OktaTestsTable run={run} running={running} />
      </Region>

      {assessment && (
        <Region title={t("providers.common.administrators")}
          description={t("providers.okta.enrollmentAndEnforcementAreDecidedSeparatelyForEvery")}>
          <Facts placement="page">
            <MetadataListItem label={t("providers.okta.enrollment")}>{partText(assessment.enrollment, connectorText("providers.okta.scopeEnrolled"))}</MetadataListItem>
            <MetadataListItem label={t("providers.okta.enforcement")}>{partText(assessment.enforcement, connectorText("providers.okta.scopeEnforced"))}</MetadataListItem>
          </Facts>
          {assessment.accounts.length > 0 && (
            <AccountsTable accounts={assessment.accounts} differences={assessment.differences} roster={connection.roster} busy={deciding}
              onDecide={(account, change) => decide(account, change)} />
          )}
        </Region>
      )}

      <Region title={t("providers.common.access")} description={t("providers.okta.theReadOnlyScopesTheServiceAppNeeds")}>
        <Rows aria-label={t("providers.okta.oktaAccess")}>
          {connection.scopes.map((scope) => (
            <ListItem
              key={scope.scope}
              label={<MachineText>{scope.scope}</MachineText>}
              description={scope.purpose}
              endContent={<LifecycleText kind="connector_scope" state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"} />}
            />
          ))}
        </Rows>
      </Region>
    </Page>
  );
}
