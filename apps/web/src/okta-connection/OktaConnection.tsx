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
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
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
import { StatusMark } from "../ui/status/StatusMark";
import { WorkspacePending } from "../WorkspaceFeedback";
import { oktaConnectionKeys, oktaRunRefetchInterval } from "./queries";
import {
  decideOktaRoster,
  loadOktaConnection,
  runOktaCheck,
  type OktaAccountResult as Account,
  type OktaConnection as Connection,
  type OktaRosterChange,
  type OktaRosterEntry,
  type OktaRun,
} from "./transport";

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };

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

function EnrollmentCell({ account }: { account: Account }) {
  const factors = account.factorTypes.map((type) => FACTOR_NAMES[type] ?? type);
  switch (account.enrollment) {
    case "enrolled":
      return <StatusMark form="on" label="Enrolled" detail={factors.join(", ")} />;
    case "not_enrolled":
      return <StatusMark form="failure" label="Not enrolled" detail={factors.length > 0 ? factors.join(", ") : "Password only"} />;
    case "undetermined":
      return <StatusMark form="attention" label="Not decided" detail="Okta lists authenticators but no factor" />;
    default:
      return <StandingText account={account} />;
  }
}

function EnforcementCell({ account }: { account: Account }) {
  const rule = account.appliedRuleName ? `Rule: ${account.appliedRuleName}` : undefined;
  switch (account.enforcement) {
    case "enforced":
      return <StatusMark form="on" label="Two factors required" detail={rule} />;
    case "not_enforced":
      return <StatusMark form="failure" label="One factor allowed" detail={rule} />;
    case "undetermined":
      return <StatusMark form="attention" label="Not decided" detail={rule ?? "No Admin Console rule decides it"} />;
    default:
      return null;
  }
}

/** Why an account is listed without being evaluated. */
function StandingText({ account }: { account: Account }) {
  switch (account.standing) {
    case "deactivated":
      return <StatusMark form="plain" label="Deactivated" detail="Listed, not counted" />;
    case "suspended":
      return <StatusMark form="plain" label="Suspended" detail="Listed, not counted" />;
    case "excluded":
      return (
        <StatusMark form="plain" label="Excluded"
          detail={account.exclusion ? <>Until <DateText value={account.exclusion.expiresOn} />: {account.exclusion.reason}</> : undefined} />
      );
    case "outside_roster":
      return <StatusMark form="attention" label="Not in the roster" detail="Add it to the roster or exclude it" />;
    case "unread":
      return <StatusMark form="attention" label="Not read" detail="Okta returned no account" />;
    default:
      return null;
  }
}

/** The operator's current decision for an account, which applies from the next run. */
function DecisionText({ entry }: { entry: OktaRosterEntry | undefined }) {
  if (!entry) return <Text type="supporting" color="secondary">Not decided</Text>;
  if (entry.decision === "expected") return <Text type="supporting" color="secondary">In the roster</Text>;
  return (
    <Text type="supporting" color="secondary">
      Excluded{entry.expiresOn && <> until <DateText value={entry.expiresOn} /></>}
    </Text>
  );
}

function decisionItems(entry: OktaRosterEntry | undefined, decide: (change: OktaRosterChange) => void) {
  const add = { label: "Add to roster", onClick: () => decide("expected") };
  const exclude = { label: "Exclude", onClick: () => decide("excluded") };
  if (!entry) return [add, exclude];
  return entry.decision === "expected"
    ? [exclude, { label: "Remove from roster", onClick: () => decide("removed") }]
    : [add, { label: "End exclusion", onClick: () => decide("removed") }];
}

function partText(part: { satisfied: number; total: number }, word: string): string {
  return `${part.satisfied} of ${part.total} ${word}`;
}

const isoDate = /^\d{4}-\d{2}-\d{2}$/;

function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}

function ExcludeDrawer({ account, busy, error, onSave, onClose }: {
  account: Account | null;
  busy: boolean;
  error: string;
  onSave: (reason: string, expiresOn: string) => void;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const [expiresOn, setExpiresOn] = useState<DateInputProps["value"]>();
  const expiry = typeof expiresOn === "string" && isoDate.test(expiresOn) ? expiresOn : "";
  const disabledReason = !reason.trim() ? "Give a reason for the exclusion."
    : !expiry ? "Choose the last day the exclusion covers."
      : expiry < todayUtc() ? "The exclusion must cover today or a later day." : undefined;
  return (
    <FormDrawer isOpen={account !== null} title="Exclude administrator"
      subtitle="The account is listed with your reason in every run until the end of the last day, UTC, and is not evaluated."
      submitLabel="Exclude" isSubmitting={busy} isDirty={reason.trim() !== "" || expiry !== ""} error={error}
      disabledReason={disabledReason} onSubmit={() => onSave(reason.trim(), expiry)} onClose={onClose}>
      {account && (
        <VStack gap={0.5}>
          <Text weight="semibold">{accountName(account)}</Text>
          <Text type="supporting" color="secondary">{roleNames(account)}</Text>
        </VStack>
      )}
      <TextArea label="Reason" value={reason} onChange={setReason} rows={3} maxLength={REASON_LIMIT} isDisabled={busy} />
      <DateField label="Excluded until" value={expiresOn} onChange={setExpiresOn} isDisabled={busy} />
    </FormDrawer>
  );
}

function AccountsTable({ accounts, roster, busy, onDecide }: {
  accounts: readonly Account[];
  roster: readonly OktaRosterEntry[];
  busy: boolean;
  onDecide: (account: Account, change: OktaRosterChange) => void;
}) {
  const isNarrow = useIsNarrow();
  const entries = new Map(roster.map((entry) => [entry.userId, entry]));
  const name = (account: Account) => (
    <VStack gap={0.5}>
      <Text weight="semibold">{accountName(account)}</Text>
      <Text type="supporting" color="secondary">{roleNames(account) || "No admin role"}</Text>
      <DecisionText entry={entries.get(account.userId)} />
    </VStack>
  );
  const menu = (account: Account) => (
    <MoreMenu label={`Roster actions for ${accountName(account)}`} size="lg" alignment="end" isDisabled={busy}
      items={decisionItems(entries.get(account.userId), (change) => onDecide(account, change))} />
  );
  const result = (account: Account) => account.outcome ? <CheckResultBadge result={account.outcome} /> : null;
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
        <EnrollmentCell account={account} />
        <EnforcementCell account={account} />
        {result(account)}
      </VStack>
    ),
  }] : [
    { key: "userId", header: "Administrator", width: proportional(2, { minWidth: 180 }), renderCell: name },
    { key: "enrollment", header: "Enrollment", width: proportional(1.5, { minWidth: 140 }), renderCell: (account) => <EnrollmentCell account={account} /> },
    { key: "enforcement", header: "Enforcement", width: proportional(1.5, { minWidth: 140 }), renderCell: (account) => <EnforcementCell account={account} /> },
    { key: "outcome", header: "Result", width: proportional(1, { minWidth: 120 }), renderCell: result },
    { key: "actions", header: "Actions", width: pixel(72), renderCell: menu },
  ];
  return (
    <Table aria-label="Okta administrators" data={[...accounts]} idKey="userId" density="compact" dividers="rows" columns={columns} />
  );
}

/** The Okta org this workspace reads through an API service app, its scopes, the roster and the latest result. */
export default function OktaConnection({ access, onHeaderAction }: {
  access: WorkspaceAccess;
  onHeaderAction: (action: ReactNode) => void;
}) {
  const toast = useActionToast();
  const [starting, setStarting] = useState(false);
  const [deciding, setDeciding] = useState(false);
  const [excluding, setExcluding] = useState<Account | null>(null);
  const [excludeError, setExcludeError] = useState("");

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

  const runNow = useCallback(() => {
    setStarting(true);
    runOktaCheck(access)
      .then((connection) => {
        setConnection(connection);
        toast.done("Run started");
      })
      .catch((error) => {
        if (error instanceof ControlApiError && error.code === "okta_run_in_progress") {
          toast.failed("A run is already in progress");
          refresh();
        } else {
          toast.failed("The Okta check could not run.", { retry: runNow });
        }
      })
      .finally(() => setStarting(false));
  }, [access, setConnection, refresh, toast]);

  const configured = load.kind === "ready" && load.connection.configured;
  const running = load.kind === "ready" && load.connection.running;
  useEffect(() => {
    onHeaderAction(configured ? (
      <Button label="Run now" variant="primary" isLoading={starting || running} isDisabled={starting || running} onClick={runNow} />
    ) : null);
  }, [configured, starting, running, runNow, onHeaderAction]);
  useEffect(() => () => onHeaderAction(null), [onHeaderAction]);

  function decide(account: Account, change: OktaRosterChange, exclusion?: { reason: string; expiresOn: string }) {
    if (change === "excluded" && !exclusion) {
      setExcludeError("");
      setExcluding(account);
      return;
    }
    setDeciding(true);
    setExcludeError("");
    decideOktaRoster(access, account.userId, change, exclusion)
      .then((connection) => {
        setConnection(connection);
        setExcluding(null);
        toast.done(change === "expected" ? "Added to the roster" : change === "excluded" ? "Excluded" : "Removed from the roster");
      })
      .catch(() => {
        if (exclusion) setExcludeError("The exclusion could not be saved. Try again.");
        else toast.failed("The roster could not be changed. Try again.");
        refresh();
      })
      .finally(() => setDeciding(false));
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
  return (
    <VStack gap={6}>
      <Region title="Connection"
        description="Open Compliance signs in to this org with the service app's private key for every run and writes nothing to Okta.">
        <Panel>
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Org">{connection.org ? <Code>{connection.org}</Code> : "Not available"}</MetadataListItem>
            <MetadataListItem label="Connection"><ConnectorHealthText state={connection.health} /></MetadataListItem>
            <MetadataListItem label="Schedule">
              {connection.intervalHours ? `Every ${connection.intervalHours} hour${connection.intervalHours === 1 ? "" : "s"}` : "Not available"}
            </MetadataListItem>
            <MetadataListItem label="Next run">
              {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime /> : "When the server starts its schedule"}
            </MetadataListItem>
          </MetadataList>
        </Panel>
        {failure && <Banner status="error" role="alert" title={failure.title} description={failure.description} />}
        {!failure && missing.length > 0 && (
          <Banner status="warning" role="status"
            title={`Okta did not grant ${missing.join(", ")}`}
            description="The parts of the check that need it are insufficient evidence until a super administrator grants it to the service app." />
        )}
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
                {scope.granted === null ? <StatusMark form="plain" label="Not checked yet" />
                  : scope.granted ? <StatusMark form="on" label="Granted" />
                    : <StatusMark form="failure" label="Missing" />}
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
            {differences > 0 && (
              <Banner status="warning" role="status"
                title={`${differences} administrator${differences === 1 ? " differs" : "s differ"} from the roster`}
                description="A run never passes while a difference is open. Add each one to the roster, exclude it or remove it; decisions apply from the next run." />
            )}
            {assessment && assessment.accounts.length > 0 && (
              <AccountsTable accounts={assessment.accounts} roster={connection.roster} busy={deciding}
                onDecide={(account, change) => decide(account, change)} />
            )}
          </VStack>
        )}
      </Region>

      <ExcludeDrawer key={excluding?.userId ?? "closed"} account={excluding} busy={deciding} error={excludeError}
        onSave={(reason, expiresOn) => excluding && decide(excluding, "excluded", { reason, expiresOn })}
        onClose={() => setExcluding(null)} />
    </VStack>
  );
}
