import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark, type StatusForm } from "../ui/status/StatusMark";
import { isMissingOrIncompleteRoster } from "./OnePasswordNotice";
import {
  ONEPASSWORD_RULE_ID,
  type OnepasswordConnection,
  type OnepasswordPersonResult,
  type OnepasswordRun,
  type OnepasswordUnmatchedAccount,
  type OnepasswordUnmatchedStanding,
  type OnepasswordUserEventMetadata,
  type OnepasswordVaultState,
} from "./transport";

const HR_STATUS_LABELS: Readonly<Record<OnepasswordPersonResult["hrStatus"], string>> = {
  active: "Active",
  not_started: "Not started",
  leaver: "Leaver",
  other: "Other status",
};

const VAULT_STATE_LABELS: Readonly<Record<OnepasswordVaultState, string>> = {
  active: "Active vault",
  suspended: "Suspended vault",
  unknown: "Vault state unknown",
};

function daysText(days: number | null): string {
  if (days === null) return "Not set";
  return days === 1 ? "1 day" : `${days} days`;
}

function rosterFactText(run: OnepasswordRun | null): string {
  if (!run) return "Read on next run";
  if (run.failure !== null) return "Not read";
  if (!run.assessment.rosterSource) return "None recorded";
  return run.assessment.rosterComplete
    ? run.assessment.rosterSource
    : `${run.assessment.rosterSource} (incomplete)`;
}

function vaultStateText(state: OnepasswordVaultState | null, rawState: string | null): string {
  if (!state) return "No vault account";
  if (state === "unknown" && rawState) return `Unknown (${rawState})`;
  return VAULT_STATE_LABELS[state];
}

function unresolvedAccountLabel(standing: OnepasswordPersonResult["standing"]): string | null {
  switch (standing) {
    case "ambiguous":
      return "Match ambiguous";
    case "no_work_email":
      return "Not matched (no work email)";
    case "roster_status_unknown":
      return "Not checked (unknown HR status)";
    default:
      return null;
  }
}

function personTitle(person: OnepasswordPersonResult): string {
  return person.workEmail?.trim() || person.personId;
}

function accountTitle(person: OnepasswordPersonResult): string {
  return person.vaultDisplayName?.trim() || person.vaultEmail?.trim() || person.matchedUserId || "No vault account";
}

function eventSummaryLine(events: OnepasswordUserEventMetadata): string | null {
  const parts: string[] = [];
  if (events.signInCount > 0) {
    parts.push(`${events.signInCount} ${events.signInCount === 1 ? "sign-in" : "sign-ins"}`);
  }
  if (events.mfaSignInCount > 0) {
    parts.push(`${events.mfaSignInCount} MFA`);
  }
  if (events.failedMfaSignInCount > 0) {
    parts.push(`${events.failedMfaSignInCount} failed MFA`);
  }
  if (events.mfaEventCount > 0) {
    parts.push(`${events.mfaEventCount} MFA ${events.mfaEventCount === 1 ? "event" : "events"}`);
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

function EventMetadataCell({ events }: { events: OnepasswordUserEventMetadata }) {
  const summary = eventSummaryLine(events);
  if (!summary) {
    return <Text color="secondary">No events in window</Text>;
  }
  const lastSeen = events.lastMfaSignInAt
    ? <>Last MFA <DateText value={events.lastMfaSignInAt} withTime /></>
    : events.lastSignInAt
      ? <>Last sign-in <DateText value={events.lastSignInAt} withTime /></>
      : events.lastMfaEventAt
        ? <>Last MFA event <DateText value={events.lastMfaEventAt} withTime /></>
        : null;
  const action = events.lastMfaEventAction
    ? <MachineText type="supporting" color="secondary"><BreakAtSeparators value={events.lastMfaEventAction} /></MachineText>
    : null;

  return (
    <TightStack>
      <Text>{summary}</Text>
      {(lastSeen || action) && <InlineFacts items={[lastSeen, action]} />}
    </TightStack>
  );
}

function notEvaluatedReason(connection: OnepasswordConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect 1Password to compare vault accounts against the HR people roster."
      : "No run yet. Choose Run now to read 1Password users and 120-day audit events and compare them against the HR people roster.";
  }
  if (run.failure !== null) {
    return "The latest run could not authenticate with 1Password, so workforce enrolment and leavers were not evaluated.";
  }
  if (connection.health === "revoked") {
    return "1Password refused the OAuth credentials, so workforce enrolment and leavers were not evaluated.";
  }
  if (run.assessment.scimUnsupported) {
    return "Automated provisioning (SCIM) is active on this 1Password account, so the Users API is not supported and workforce enrolment was not evaluated.";
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return "1Password refused a required read scope, so workforce enrolment and leavers were not evaluated.";
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return "1Password rate-limited the latest run, so workforce enrolment and leavers were not evaluated.";
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return "The 1Password listing ended early, so workforce enrolment and leavers were not evaluated.";
  }
  if (isMissingOrIncompleteRoster(connection)) {
    return run.assessment.rosterSource
      ? `The latest HR people roster from ${run.assessment.rosterSource} is incomplete, so workforce enrolment and leavers were not evaluated.`
      : "No HR people roster is recorded for this workspace yet, so workforce enrolment and leavers were not evaluated.";
  }
  return "The latest run did not read 1Password users and audit events in full, so workforce enrolment and leavers were not evaluated.";
}

function PeopleTable({ people }: { people: readonly OnepasswordPersonResult[] }) {
  const personCell = (item: OnepasswordPersonResult) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={personTitle(item)} /></Text>
      <InlineFacts
        items={[
          HR_STATUS_LABELS[item.hrStatus],
          item.endDate ? <>Left <DateText value={item.endDate} /></> : null,
        ]}
      />
    </TightStack>
  );

  const accountCell = (item: OnepasswordPersonResult) => {
    const unresolved = unresolvedAccountLabel(item.standing);
    if (unresolved) {
      return <Text color="secondary">{unresolved}</Text>;
    }
    if (!item.matchedUserId) {
      return <Text color="secondary">No vault account</Text>;
    }
    const title = accountTitle(item);
    const secondaryEmail = item.vaultEmail && item.vaultEmail !== title ? item.vaultEmail : null;
    return (
      <TightStack>
        <Text><BreakAtSeparators value={title} /></Text>
        <InlineFacts
          items={[
            vaultStateText(item.vaultState, item.vaultRawState),
            secondaryEmail ? <BreakAtSeparators value={secondaryEmail} /> : null,
          ]}
        />
      </TightStack>
    );
  };

  const standingCell = (item: OnepasswordPersonResult) => (
    <LifecycleText kind="onepassword_person" state={item.standing} />
  );

  const narrowColumns: TableColumn<OnepasswordPersonResult>[] = [{
    key: "person",
    header: "Person",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={personTitle(item)} /></Text>
        <InlineFacts
          items={[
            HR_STATUS_LABELS[item.hrStatus],
            unresolvedAccountLabel(item.standing) ?? vaultStateText(item.vaultState, item.vaultRawState),
            eventSummaryLine(item.events),
          ]}
        />
        {standingCell(item)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<OnepasswordPersonResult>[] = [
    { key: "person", header: "Person", width: proportional(1.4, { minWidth: 0 }), renderCell: personCell },
    { key: "account", header: "1Password account", width: proportional(1.2, { minWidth: 0 }), renderCell: accountCell },
    {
      key: "events",
      header: "MFA and sign-in events",
      width: proportional(1.3, { minWidth: 0 }),
      renderCell: (item) => <EventMetadataCell events={item.events} />,
    },
    { key: "standing", header: "Status", width: proportional(1.0, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="1Password workforce enrolment and leavers"
      data={people}
      idKey="personId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

const UNMATCHED_STANDING_SPEC: Readonly<Record<OnepasswordUnmatchedStanding, { form: Exclude<StatusForm, "badge">; label: string }>> = {
  approved: { form: "on", label: "Approved" },
  unapproved_active: { form: "failure", label: "Unapproved active" },
  approval_not_set: { form: "attention", label: "Approval not set" },
  suspended: { form: "plain", label: "Suspended" },
  vault_state_unknown: { form: "attention", label: "Vault state unknown" },
  recorded_only: { form: "plain", label: "Recorded only" },
};

function unmatchedStandingCell(standing: OnepasswordUnmatchedStanding | undefined) {
  const spec = UNMATCHED_STANDING_SPEC[standing ?? "recorded_only"];
  return <StatusMark form={spec.form} label={spec.label} />;
}

function approvedFactText(approved: readonly string[] | null): string {
  if (approved === null) return "Not set";
  if (approved.length === 0) return "None";
  return approved.length === 1 ? "1 account" : `${approved.length} accounts`;
}

function approvedSummaryText(approved: readonly string[] | null): string {
  if (approved === null) return "Approved unmatched accounts is not set.";
  if (approved.length === 0) return "Confirmed none approved; every active unmatched account fails.";
  return approved.length === 1
    ? "1 unmatched account approved in test settings."
    : `${approved.length} unmatched accounts approved in test settings.`;
}

function UnmatchedAccountsTable({ accounts }: { accounts: readonly OnepasswordUnmatchedAccount[] }) {
  const titleOf = (account: OnepasswordUnmatchedAccount) => account.displayName?.trim() || account.email;

  const narrowColumns: TableColumn<OnepasswordUnmatchedAccount>[] = [{
    key: "account",
    header: "1Password account",
    width: proportional(1),
    renderCell: (account) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={titleOf(account)} /></Text>
        <InlineFacts
          items={[
            account.displayName?.trim() ? <BreakAtSeparators value={account.email} /> : null,
            vaultStateText(account.state, account.rawState),
            eventSummaryLine(account.events) ?? "No events in window",
          ]}
        />
        {unmatchedStandingCell(account.standing)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<OnepasswordUnmatchedAccount>[] = [
    {
      key: "account",
      header: "1Password account",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (account) => (
        <TightStack>
          <Text weight="semibold"><BreakAtSeparators value={titleOf(account)} /></Text>
          <InlineFacts
            items={[
              account.displayName?.trim() ? <BreakAtSeparators value={account.email} /> : null,
              vaultStateText(account.state, account.rawState),
            ]}
          />
        </TightStack>
      ),
    },
    {
      key: "created",
      header: "Created",
      width: proportional(0.85, { minWidth: 0 }),
      renderCell: (account) => (
        account.createTime ? <DateText value={account.createTime} /> : <Text color="secondary">Not reported</Text>
      ),
    },
    {
      key: "events",
      header: "MFA and sign-in events",
      width: proportional(1.25, { minWidth: 0 }),
      renderCell: (account) => <EventMetadataCell events={account.events} />,
    },
    {
      key: "standing",
      header: "Status",
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (account) => unmatchedStandingCell(account.standing),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Accounts with no HR roster match"
      data={accounts}
      idKey="userId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/**
 * Resolved test parameters, shared HR people roster enrolment & leaver suspension results,
 * per-person 120-day MFA and sign-in audit event metadata, and any unmatched 1Password accounts.
 */
export default function OnePasswordPeopleRegion({
  connection,
}: {
  connection: OnepasswordConnection;
}) {
  const { parameters, latestRun: run } = connection;
  const completedAssessment = run && run.failure === null && hasCompleteCollection(run.assessment)
    ? run.assessment
    : null;
  const people = completedAssessment ? completedAssessment.people : [];
  const unmatchedAccounts = completedAssessment ? completedAssessment.unmatchedAccounts : [];

  return (
    <Region
      title="Workforce enrolment and leavers"
      description="HR people matched by work email against 1Password accounts."
      actions={<Link href={testHref(ONEPASSWORD_RULE_ID)} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="Enrolment and leaver parameters">
        <MetadataListItem label="HR people roster">{rosterFactText(run)}</MetadataListItem>
        <MetadataListItem label="Leaver grace period">{daysText(parameters.leaverGraceDays)}</MetadataListItem>
        <MetadataListItem label="Approved unmatched">
          {approvedFactText(parameters.approvedUnmatchedAccounts)}
        </MetadataListItem>
        {completedAssessment && (
          <MetadataListItem label="Active enrolled">
            {`${completedAssessment.activeEnrolled} of ${completedAssessment.activePeople}`}
          </MetadataListItem>
        )}
        {completedAssessment && (
          <MetadataListItem label="Leavers suspended or absent">
            {`${completedAssessment.leaversSatisfied} of ${completedAssessment.leaversTotal}`}
          </MetadataListItem>
        )}
      </Facts>

      {!completedAssessment ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : people.length > 0 ? (
        <PeopleTable people={people} />
      ) : (
        <Text color="secondary">No active people or leavers in scope in the latest run.</Text>
      )}

      {unmatchedAccounts.length > 0 && (
        <Region
          level={3}
          title="Accounts with no HR roster match"
          meta={unmatchedAccounts.length === 1 ? "1 account" : `${unmatchedAccounts.length} accounts`}
          description={`Active accounts with no HR match fail unless approved. ${approvedSummaryText(parameters.approvedUnmatchedAccounts)}`}
        >
          <UnmatchedAccountsTable accounts={unmatchedAccounts} />
        </Region>
      )}
    </Region>
  );
}
