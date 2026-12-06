import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { REASON_LIMIT } from "../google-workspace/GoogleWorkspaceDrawers";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderMenu, PageHeaderStatus, usePageHeadingId } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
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

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type Exclusion = { reason: string; expiresOn: string };
type RosterDecision = { account: Account; change: OktaRosterChange; exclusion?: Exclusion };
type ScheduleChange = { intervalHours: number; enabled: boolean };

const ADMIN_MFA_RULE_ID = "okta.admin-mfa";
const ADMIN_MFA_TITLE = "Administrator multi-factor authentication";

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
    title: "The private key could not be read",
    description: "Nothing was read. Check that OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE names a readable PEM key, then run again.",
  },
  key_refused: {
    title: "Okta refused the service app's key",
    description: "Nothing was read. The key may have expired or been deactivated: rotate it as the setup guide describes, then run again.",
  },
  no_scope: {
    title: "Okta granted none of the scopes",
    description: "Nothing was read. A super administrator grants the four read-only scopes to the service app.",
  },
  unavailable: {
    title: "Okta could not be reached",
    description: "Nothing was read. Run again; connection health shows when Okta answers.",
  },
};

/** Okta's own names for the standard admin roles; a custom role keeps the label Okta gives it. */
const ROLE_NAMES: Record<string, string> = {
  SUPER_ADMIN: "Super administrator",
  ORG_ADMIN: "Organization administrator",
  APP_ADMIN: "Application administrator",
  USER_ADMIN: "Group administrator",
  HELP_DESK_ADMIN: "Help desk administrator",
  READ_ONLY_ADMIN: "Read-only administrator",
  MOBILE_ADMIN: "Mobile administrator",
  API_ACCESS_MANAGEMENT_ADMIN: "API access management administrator",
  REPORT_ADMIN: "Report administrator",
  GROUP_MEMBERSHIP_ADMIN: "Group membership administrator",
  ACCESS_CERTIFICATIONS_ADMIN: "Access certifications administrator",
  ACCESS_REQUESTS_ADMIN: "Access requests administrator",
};

/** Okta's factor types as its Admin Console names them. */
const FACTOR_NAMES: Record<string, string> = {
  push: "Okta Verify push",
  signed_nonce: "Okta FastPass",
  "token:software:totp": "Authenticator app code",
  "token:hotp": "Hardware code",
  "token:hardware": "Hardware token",
  token: "RSA or Symantec token",
  webauthn: "Security key or biometric",
  u2f: "Security key",
  web: "Duo",
  sms: "SMS",
  call: "Voice call",
  email: "Email",
  question: "Security question",
};

function roleNames(account: Account): string {
  const names = account.roles.map((role) => {
    const name = ROLE_NAMES[role.roleType] ?? role.label ?? role.roleType;
    return role.groupId ? `${name} through a group` : name;
  });
  return [...new Set(names)].join(", ");
}

function accountName(account: Account): string {
  return account.login ?? "Account not read";
}

/** An account the run listed without evaluating it has no enrollment, enforcement or result of its own. */
function NotEvaluated() {
  return <Text type="supporting" color="secondary">Not evaluated</Text>;
}

/** Factor types Okta lists that never enroll an account: an active one is not what enrolled it. */
const UNCOUNTED_FACTOR_TYPES: ReadonlySet<string> = new Set(["email", "question"]);

/** A factor type that proves possession of a device or key, or reaches the person by SMS or voice call. */
function countsAsEnrolled(type: string): boolean {
  return Object.hasOwn(FACTOR_NAMES, type) && !UNCOUNTED_FACTOR_TYPES.has(type);
}

/** What the enrollment cell says beside its state. */
function enrollmentDetail(account: Account): string {
  if (account.enrollment === "undetermined") return "Okta lists an authenticator but no factor that counts";
  if (account.smsOrVoiceOnly) return "SMS or voice only";
  const factors = account.factorTypes.map((type) => FACTOR_NAMES[type] ?? type);
  if (account.enrollment === "enrolled") {
    // Identity Engine can enroll an account through authenticators its factor list does not show: a phone beside another one.
    return account.factorTypes.some(countsAsEnrolled) ? factors.join(", ") : "Phone and another authenticator";
  }
  return factors.length > 0 ? factors.join(", ") : "Password only";
}

function EnrollmentCell({ account }: { account: Account }) {
  if (!account.enrollment) return <NotEvaluated />;
  return <LifecycleText kind="okta_enrollment" state={account.enrollment} detail={enrollmentDetail(account)} />;
}

function EnforcementCell({ account }: { account: Account }) {
  if (!account.enforcement) return <NotEvaluated />;
  const rule = account.appliedRuleName ? `Rule: ${account.appliedRuleName}` : undefined;
  return (
    <LifecycleText kind="okta_enforcement" state={account.enforcement}
      detail={account.enforcement === "undetermined" ? rule ?? "No Admin Console rule decides it" : rule} />
  );
}

function ResultCell({ account }: { account: Account }) {
  return account.outcome ? <CheckResultBadge result={account.outcome} /> : <NotEvaluated />;
}

/** Why an account is listed without being evaluated. */
function StandingText({ account }: { account: Account }) {
  switch (account.standing) {
    case "deactivated":
    case "suspended":
      return <LifecycleText kind="okta_standing" state={account.standing} detail="Listed, not counted" />;
    case "excluded":
      return (
        <LifecycleText kind="okta_standing" state="excluded"
          detail={account.exclusion ? <>Until <DateText value={account.exclusion.expiresOn} />: {account.exclusion.reason}</> : undefined} />
      );
    case "outside_roster":
      return <LifecycleText kind="okta_standing" state="outside_roster" detail="Add it to the roster or exclude it" />;
    case "unread":
      return <LifecycleText kind="okta_standing" state="unread" detail="Okta returned no account" />;
    default:
      return null;
  }
}

/** The operator's current decision for an account, which applies from the next run. */
function decisionText(entry: OktaRosterEntry | undefined): ReactNode {
  if (!entry) return "Not decided";
  if (entry.decision === "expected") return "In the roster";
  return <>Excluded{entry.expiresOn && <> until <DateText value={entry.expiresOn} /></>}</>;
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
  const add = { label: "Add to roster", onClick: () => decide("expected") };
  const exclude = { label: "Exclude", onClick: () => decide("excluded") };
  if (!entry) return [add, exclude];
  return entry.decision === "expected"
    ? [exclude, { label: "Remove from roster", onClick: () => decide("removed") }]
    : [add, { label: "Change exclusion", onClick: () => decide("excluded") }, { label: "End exclusion", onClick: () => decide("removed") }];
}

function partText(part: { satisfied: number; total: number }, word: string): string {
  return `${part.satisfied} of ${part.total} ${word}`;
}

const isoDate = /^\d{4}-\d{2}-\d{2}$/;

function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}

function ExcludeDrawer({ account, current, busy, error, onSave, onClose }: {
  account: Account | null;
  /** The exclusion in force, which the drawer changes. */
  current: OktaRosterEntry | undefined;
  busy: boolean;
  error: string;
  onSave: (reason: string, expiresOn: string) => void;
  onClose: () => void;
}) {
  const [reason, setReason] = useState(current?.decision === "excluded" ? current.reason ?? "" : "");
  const [expiresOn, setExpiresOn] = useState<DateInputProps["value"]>(
    (current?.decision === "excluded" ? current.expiresOn ?? undefined : undefined) as DateInputProps["value"],
  );
  const expiry = typeof expiresOn === "string" && isoDate.test(expiresOn) ? expiresOn : "";
  const disabledReason = !reason.trim() ? "Give a reason for the exclusion."
    : !expiry ? "Choose the last day the exclusion covers."
      : expiry < todayUtc() ? "The exclusion must cover today or a later day." : undefined;
  return (
    <FormDrawer isOpen={account !== null} title={current?.decision === "excluded" ? "Change exclusion" : "Exclude administrator"}
      subtitle="The account is listed with your reason in every run until the end of the last day, UTC, and is not evaluated."
      submitLabel={current?.decision === "excluded" ? "Save exclusion" : "Exclude"} isSubmitting={busy}
      isDirty={reason.trim() !== (current?.reason ?? "") || expiry !== (current?.expiresOn ?? "")} error={error}
      disabledReason={disabledReason} onSubmit={() => onSave(reason.trim(), expiry)} onClose={onClose}>
      {account && (
        <VStack gap={0.5}>
          <Text weight="semibold">{accountName(account)}</Text>
          <Text type="supporting" color="secondary">{roleNames(account)}</Text>
        </VStack>
      )}
      <TextArea label="Reason" value={reason} onChange={setReason} rows={3} maxLength={REASON_LIMIT} isDisabled={busy} />
      <DateField label="Excluded until (UTC)" value={expiresOn} onChange={setExpiresOn} isDisabled={busy}
        min={todayUtc() as DateInputProps["min"]} />
    </FormDrawer>
  );
}

function OktaTestsTable({ run, running }: { run: OktaRun | null; running: boolean }) {
  const isNarrow = useIsNarrow();
  const rows: OktaTestRow[] = [{ ruleId: ADMIN_MFA_RULE_ID, title: ADMIN_MFA_TITLE, run }];
  const resultCell = (row: OktaTestRow) => {
    if (!row.run) return <CheckResultBadge result="not_run" />;
    const { assessment } = row.run.receipt;
    return (
      <VStack gap={0.5}>
        <CheckResultBadge result={row.run.outcome} />
        <CoverageText
          coverage={COVERAGE_KINDS[assessment.coverage]}
          detail={assessment.coverageReasons.length > 0 ? reasonText(assessment.coverageReasons) : undefined}
        />
      </VStack>
    );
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
      <VStack gap={0.5}>
        <DateText value={row.run.finishedAt} withTime />
        <Link href={evidenceHref(row.run.checkId)} hasUnderline>Open check</Link>
      </VStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );
  const columns: TableColumn<OktaTestRow>[] = isNarrow ? [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <VStack gap={1}>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <HStack gap={3} vAlign="center" wrap="wrap">
            {resultCell(row)}
            {row.run && <Link href={evidenceHref(row.run.checkId)} hasUnderline>Open check</Link>}
          </HStack>
        </VStack>
      );
    },
  }] : [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];
  return (
    <Table aria-label="Okta tests" data={rows} idKey="ruleId"
      density="compact" dividers="rows" hasHover verticalAlign="middle" columns={columns} />
  );
}

function AccountsTable({ accounts, differences, roster, busy, onDecide }: {
  accounts: readonly Account[];
  differences: readonly { userId: string; kind: string }[];
  roster: readonly OktaRosterEntry[];
  busy: boolean;
  onDecide: (account: Account, change: OktaRosterChange) => void;
}) {
  const isNarrow = useIsNarrow();
  const entries = new Map(roster.map((entry) => [entry.userId, entry]));
  // Only a run that listed the roles can say an account holds none.
  const holdsNoRole = new Set(differences.filter((difference) => difference.kind === "removed").map((difference) => difference.userId));
  const name = (account: Account) => (
    <VStack gap={0.5}>
      <Text weight="semibold">{accountName(account)}</Text>
      <SupportingLine facts={[roleNames(account) || (holdsNoRole.has(account.userId) && "No admin role"), pendingDecision(account, entries.get(account.userId))]} />
      <StandingText account={account} />
    </VStack>
  );
  const menu = (account: Account) => (
    <MoreMenu label={`Roster actions for ${accountName(account)}`} size="lg" alignment="end" isDisabled={busy}
      items={decisionItems(entries.get(account.userId), (change) => onDecide(account, change))} />
  );
  const columns: TableColumn<Account>[] = isNarrow ? [{
    key: "userId",
    header: "Administrator",
    width: proportional(1),
    renderCell: (account) => (
      <VStack gap={2}>
        <HStack gap={2} justify="between" vAlign="start">
          {name(account)}
          {menu(account)}
        </HStack>
        {account.standing === "evaluated" && (
          <>
            <EnrollmentCell account={account} />
            <EnforcementCell account={account} />
            <ResultCell account={account} />
          </>
        )}
      </VStack>
    ),
  }] : [
    { key: "userId", header: "Administrator", width: proportional(1.6), renderCell: name },
    { key: "enrollment", header: "Enrollment", renderCell: (account) => <EnrollmentCell account={account} /> },
    { key: "enforcement", header: "Enforcement", renderCell: (account) => <EnforcementCell account={account} /> },
    { key: "outcome", header: "Result", renderCell: (account) => <ResultCell account={account} /> },
    { key: "actions", header: "Actions", width: pixel(72), renderCell: menu },
  ];
  return (
    <Table aria-label="Okta administrators" data={[...accounts]} idKey="userId" density="compact" dividers="rows" columns={columns} />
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
  if (refreshFailure) {
    return (
      <Banner status="warning" role="status" title="Okta data could not be refreshed"
        description={<>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />} />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner status="warning" role="status" title="Okta is disconnected"
        description={<span>Scheduled runs are stopped and earlier results stay. Reconnect Okta on <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run the check again.</span>} />
    );
  }
  if (failure) return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  if (missing.length > 0) {
    return (
      <Banner status="warning" role="status" title={`Okta did not grant ${missing.join(", ")}`}
        description="The parts of the check that need it are insufficient evidence until a super administrator grants it to the service app." />
    );
  }
  if (differences > 0) {
    return (
      <Banner status="warning" role="status"
        title={`${differences} administrator${differences === 1 ? " differs" : "s differ"} from the roster`}
        description="A run never passes while a difference is open. Add each one to the roster, exclude it or remove it; decisions apply from the next run." />
    );
  }
  return null;
}

/** The Okta org this workspace reads through an API service app, its tests, administrators and access. */
export default function OktaConnection({ access, onHeaderAction }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const headingId = usePageHeadingId();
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
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        // An ended session or a refusal goes to the sign-in or the refusal through the query client's session scope.
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && (error.code === "okta_run_in_progress" || error.code === "connector_disconnected")) {
          toast.failed(error.code === "okta_run_in_progress" ? "A run is already in progress" : "Okta is disconnected");
          refresh();
        } else {
          toast.failed("The Okta check could not run.", { retry: runNow });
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
        toast.done(change.enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        const message = error instanceof ControlApiError && error.code === "connector_disconnected"
          ? "Okta is disconnected" : "The schedule could not be saved. Try again.";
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
        toast.done("Okta is disconnected.");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setDisconnectError("Okta could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Okta is connected again."),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        toast.failed("Okta could not be reconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const configured = load.kind === "ready" && load.connection.configured;
  const running = load.kind === "ready" && load.connection.running;
  const disconnected = load.kind === "ready" && load.connection.disconnected;
  const schedule = load.kind === "ready" ? load.connection.schedule : null;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  // DESIGN.md pattern 18: Run now before the first run, Run again after it.
  const runLabel = load.kind === "ready" && load.connection.latestRun ? "Run again" : "Run now";
  useEffect(() => {
    // While the schedule is off, Enable schedule is a visible secondary action; once on, Edit schedule and
    // Disable schedule sit in the header menu alongside links out and Disconnect (DESIGN.md pattern 18).
    onHeaderAction(configured ? (
      <>
        {!scheduleOn && (
          <Button label="Enable schedule" variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
        )}
        <Button label={runLabel} variant="secondary" isLoading={starting || running}
          isDisabled={starting || running || disconnected} onClick={runNow} />
        <PageHeaderMenu size={undefined} label="Okta connection actions" items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: "Disable schedule", isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          { label: "Open Setup check", href: views["setup-check"].href },
          { label: "Manage connectors", href: views.connectors.href },
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: "Reconnect", isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: "Disconnect", variant: "destructive" as const, isDisabled: togglingConnection,
              onClick: () => {
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
        ]} />
      </>
    ) : null);
  }, [
    configured, starting, running, disconnected, runNow, runLabel, onHeaderAction,
    scheduleOn, savingSchedule, intervalHours, openSchedule, changeSchedule, togglingConnection, reconnect,
  ]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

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
        toast.done(change === "expected" ? "Added to the roster" : change === "excluded" ? "Excluded" : "Removed from the roster");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (exclusion) setExcludeError("The exclusion could not be saved. Try again.");
        else toast.failed("The roster could not be changed. Try again.");
        refresh();
      },
    });
  }

  if (load.kind === "loading") return <WorkspacePending view="okta" />;
  if (load.kind === "error") {
    return (
      <Banner status="error" role="alert" title={<Heading level={2}>Could not load the Okta connection</Heading>}
        description="The connection and the latest result could not be read. Try again."
        endContent={<Button label="Retry" onClick={() => refresh()} />} />
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <NotSetUp capability="Okta" labelledBy={headingId} access={access}
        consequence="The administrator multi-factor check cannot run until the server administrator connects an Okta org through a read-only API service app." />
    );
  }

  const run = connection.latestRun;
  const assessment = run?.receipt.assessment;
  const missing = run?.receipt.inputs.missingScopes ?? [];
  const failure = run?.failure ? FAILURES[run.failure] : null;
  const differences = assessment?.differences.length ?? 0;
  const excludedEntry = excluding ? connection.roster.find((entry) => entry.userId === excluding.userId) : undefined;
  return (
    <VStack gap={6}>
      <PageHeaderStatus>
        <ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />
      </PageHeaderStatus>

      <PageNotice connection={connection} failure={failure} missing={missing} differences={differences}
        refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null} />

      <section aria-label="Connection">
        <Panel>
          <ConnectionFacts>
            <MetadataListItem label="Org">
              {connection.org ? <Text className="oc-machine-text">{connection.org}</Text> : "Not available"}
            </MetadataListItem>
            <MetadataListItem label="Schedule">
              {connection.schedule?.enabled ? intervalText(connection.schedule.intervalHours) : "Off"}
            </MetadataListItem>
            <MetadataListItem label="Latest run">
              {connection.running ? <LifecycleText kind="connector_run" state="running" />
                : connection.latestRun ? <DateText value={connection.latestRun.finishedAt} withTime /> : "No run yet"}
            </MetadataListItem>
            <MetadataListItem label="Next run">
              {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
                : connection.disconnected ? "Stopped" : "Not scheduled"}
            </MetadataListItem>
          </ConnectionFacts>
        </Panel>
      </section>

      <Region title="Tests"
        meta={running
          ? <LifecycleText kind="connector_run" state="running" />
          : run ? <>Last run <DateText value={run.finishedAt} withTime /></> : undefined}
        description={run === null
          ? running
            ? "The first run is in progress. The result appears here when it finishes."
            : scheduleOn
              ? "No result yet. The first scheduled run records a result for the org."
              : "No result yet. Run now, or enable the schedule, to record a result for the org."
          : "The latest result for the org. Open the test to inspect its history and rule versions."}>
        <OktaTestsTable run={run} running={running} />
      </Region>

      {assessment && (
        <Region title="Administrators"
          description="Enrollment and enforcement are decided separately for every administrator in the roster.">
          <VStack gap={4}>
            <Panel>
              <ConnectionFacts>
                <MetadataListItem label="Enrollment">{partText(assessment.enrollment, "enrolled")}</MetadataListItem>
                <MetadataListItem label="Enforcement">{partText(assessment.enforcement, "enforced")}</MetadataListItem>
              </ConnectionFacts>
            </Panel>
            {assessment.accounts.length > 0 && (
              <AccountsTable accounts={assessment.accounts} differences={assessment.differences} roster={connection.roster} busy={deciding}
                onDecide={(account, change) => decide(account, change)} />
            )}
          </VStack>
        </Region>
      )}

      <Region title="Access" description="The read-only scopes the service app needs, and whether the latest run's token held each one.">
        <Panel as="ul" layout="rows" aria-label="Okta access">
          {connection.scopes.map((scope) => (
            <li key={scope.scope}>
              <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                <VStack gap={1}>
                  <Text className="oc-machine-text">{scope.scope}</Text>
                  <Text type="supporting" color="secondary">{scope.purpose}</Text>
                </VStack>
                <LifecycleText kind="connector_scope" state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"} />
              </HStack>
            </li>
          ))}
        </Panel>
      </Region>

      {editingSchedule && (
        <ScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          subtitle="Scheduled runs read the org at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      )}

      {confirmingDisconnect && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !togglingConnection) setConfirmingDisconnect(false); }}
          title="Disconnect Okta?"
          description={[
            disconnectError,
            "No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later.",
          ].filter(Boolean).join(" ")}
          actionLabel="Disconnect"
          isActionLoading={togglingConnection}
          onAction={confirmDisconnect}
        />
      )}

      <ExcludeDrawer key={excluding?.userId ?? "closed"} account={excluding} current={excludedEntry} busy={deciding} error={excludeError}
        onSave={(reason, expiresOn) => excluding && decide(excluding, "excluded", { reason, expiresOn })}
        onClose={() => setExcluding(null)} />
    </VStack>
  );
}
