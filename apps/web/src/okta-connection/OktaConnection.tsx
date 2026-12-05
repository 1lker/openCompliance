import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { REASON_LIMIT } from "../google-workspace/GoogleWorkspaceDrawers";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { NotSetUp } from "../ui/NotSetUp";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import OktaScheduleDialog from "./OktaScheduleDialog";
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

function intervalText(hours: number): string {
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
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
    { key: "userId", header: "Administrator", width: proportional(2, { minWidth: 180 }), renderCell: name },
    { key: "enrollment", header: "Enrollment", width: proportional(1.5, { minWidth: 140 }), renderCell: (account) => <EnrollmentCell account={account} /> },
    { key: "enforcement", header: "Enforcement", width: proportional(1.5, { minWidth: 140 }), renderCell: (account) => <EnforcementCell account={account} /> },
    { key: "outcome", header: "Result", width: proportional(1, { minWidth: 120 }), renderCell: (account) => <ResultCell account={account} /> },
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

/** The Okta org this workspace reads through an API service app, its scopes, the roster and the latest result. */
export default function OktaConnection({ access, onHeaderAction }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const toast = useActionToast();
  const [excluding, setExcluding] = useState<Account | null>(null);
  const [excludeError, setExcludeError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");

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

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        // An ended session goes back to sign-in through the query client's session scope.
        if (error instanceof ApiError && error.status === 401) return;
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
        if (error instanceof ApiError && error.status === 401) return;
        const message = error instanceof ControlApiError && error.code === "connector_disconnected"
          ? "Okta is disconnected" : "The schedule could not be saved. Try again.";
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refresh();
      },
    });
  }, [saveSchedule, toast, refresh]);

  const configured = load.kind === "ready" && load.connection.configured;
  const running = load.kind === "ready" && load.connection.running;
  const disconnected = load.kind === "ready" && load.connection.disconnected;
  const schedule = load.kind === "ready" ? load.connection.schedule : null;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  useEffect(() => {
    // While the schedule is off, Enable schedule is the visible step; once on, Edit schedule and
    // Disable schedule are in the menu (DESIGN.md pattern 18).
    onHeaderAction(configured ? (
      <>
        {!scheduleOn && (
          <Button label="Enable schedule" variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
        )}
        <Button label="Run now" variant="secondary" isLoading={starting || running}
          isDisabled={starting || running || disconnected} onClick={runNow} />
        {scheduleOn && (
          <MoreMenu label="Okta connection actions" alignment="end" items={[
            { label: "Edit schedule", isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: "Disable schedule", isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
          ]} />
        )}
      </>
    ) : null);
  }, [configured, starting, running, disconnected, runNow, onHeaderAction, scheduleOn, savingSchedule, intervalHours, openSchedule, changeSchedule]);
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
        if (error instanceof ApiError && error.status === 401) return;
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
      <NotSetUp capability="Okta" headingLevel={2} access={access}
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
      <PageNotice connection={connection} failure={failure} missing={missing} differences={differences}
        refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null} />
      <Region title="Connection"
        description="Open Compliance signs in to this org with the service app's private key for every run and writes nothing to Okta.">
        <Panel>
          <MetadataList orientation="horizontal">
            <MetadataListItem label="Org">{connection.org ? <Code>{connection.org}</Code> : "Not available"}</MetadataListItem>
            <MetadataListItem label="Connection">
              <ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />
            </MetadataListItem>
            <MetadataListItem label="Schedule">
              {connection.schedule?.enabled ? intervalText(connection.schedule.intervalHours) : "Off"}
            </MetadataListItem>
            <MetadataListItem label="Next run">
              {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
                : connection.disconnected ? "Stopped" : "Not scheduled"}
            </MetadataListItem>
          </MetadataList>
        </Panel>
      </Region>

      <Region title="Scopes" description="The read-only scopes the service app needs, and whether the latest run's token held each one.">
        <Panel as="ul" layout="rows" aria-label="Okta scopes">
          {connection.scopes.map((scope) => (
            <li key={scope.scope}>
              <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                <VStack gap={1}>
                  <Text><Code size="inherit">{scope.scope}</Code></Text>
                  <Text type="supporting" color="secondary">{scope.purpose}</Text>
                </VStack>
                <LifecycleText kind="okta_scope" state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"} />
              </HStack>
            </li>
          ))}
        </Panel>
      </Region>

      <Region title="Administrator multi-factor authentication"
        meta={running
          ? <LifecycleText kind="connector_run" state="running" />
          : run ? <>Last run <DateText value={run.finishedAt} withTime /></> : undefined}
        description={running
          ? "A run is in progress. The result updates here when it ends."
          : "Enrollment and enforcement are decided separately for every administrator in the roster."}>
        {!run ? (
          <Text as="p" color="secondary">No run yet. Choose Run now to read the org's administrators.</Text>
        ) : (
          <VStack gap={4}>
            <HStack gap={4} vAlign="center" wrap="wrap">
              <CheckResultBadge result={run.outcome} />
              {assessment && (
                <>
                  <Text>{partText(assessment.enrollment, "enrolled")}</Text>
                  <Text>{partText(assessment.enforcement, "enforced")}</Text>
                </>
              )}
              <Link href={evidenceHref(run.checkId)} hasUnderline>Open check</Link>
            </HStack>
            {assessment && assessment.accounts.length > 0 && (
              <AccountsTable accounts={assessment.accounts} differences={assessment.differences} roster={connection.roster} busy={deciding}
                onDecide={(account, change) => decide(account, change)} />
            )}
          </VStack>
        )}
      </Region>

      {editingSchedule && (
        <OktaScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      )}

      <ExcludeDrawer key={excluding?.userId ?? "closed"} account={excluding} current={excludedEntry} busy={deciding} error={excludeError}
        onSave={(reason, expiresOn) => excluding && decide(excluding, "excluded", { reason, expiresOn })}
        onClose={() => setExcluding(null)} />
    </VStack>
  );
}
