import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, Region, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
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
import { ActionLink } from "../ui/layout/ActionLink";

const HR_STATUS_LABELS: Readonly<Record<OnepasswordPersonResult["hrStatus"], string>> = {
  get active() { return connectorText("providers.common.active"); },
  get not_started() { return connectorText("providers.common.notStarted"); },
  get leaver() { return connectorText("providers.onepassword.leaver"); },
  get other() { return connectorText("providers.onepassword.otherStatus"); },
};

const VAULT_STATE_LABELS: Readonly<Record<OnepasswordVaultState, string>> = {
  get active() { return connectorText("providers.onepassword.activeVault"); },
  get suspended() { return connectorText("providers.onepassword.suspendedVault"); },
  get unknown() { return connectorText("providers.onepassword.vaultStateUnknown"); },
};

function daysText(days: number | null): string {
  if (days === null) return connectorText("providers.common.notSet");
  return connectorText("providers.common.days2", { count: days, amount: formatCount(days) });
}

function rosterFactText(run: OnepasswordRun | null): string {
  if (!run) return connectorText("providers.common.readOnNextRun");
  if (run.failure !== null) return connectorText("providers.common.notRead");
  if (!run.assessment.rosterSource) return connectorText("providers.common.noneRecorded");
  return run.assessment.rosterComplete
    ? run.assessment.rosterSource
    : connectorText("providers.common.incomplete", { v0: run.assessment.rosterSource });
}

function vaultStateText(state: OnepasswordVaultState | null, rawState: string | null): string {
  if (!state) return connectorText("providers.onepassword.noVaultAccount");
  if (state === "unknown" && rawState) return connectorText("providers.onepassword.unknown2", { v0: rawState });
  return VAULT_STATE_LABELS[state];
}

function unresolvedAccountLabel(standing: OnepasswordPersonResult["standing"]): string | null {
  switch (standing) {
    case "ambiguous":
      return connectorText("providers.onepassword.matchAmbiguous");
    case "no_work_email":
      return connectorText("providers.onepassword.notMatchedNoWorkEmail");
    case "roster_status_unknown":
      return connectorText("providers.onepassword.notCheckedUnknownHRStatus");
    default:
      return null;
  }
}

function personTitle(person: OnepasswordPersonResult): string {
  return person.workEmail?.trim() || person.personId;
}

function accountTitle(person: OnepasswordPersonResult): string {
  return person.vaultDisplayName?.trim() || person.vaultEmail?.trim() || person.matchedUserId || connectorText("providers.onepassword.noVaultAccount");
}

function eventSummaryLine(events: OnepasswordUserEventMetadata): string | null {
  const parts: string[] = [];
  if (events.signInCount > 0) {
    parts.push(connectorText("providers.onepassword.signIns", { count: events.signInCount, amount: formatCount(events.signInCount) }));
  }
  if (events.mfaSignInCount > 0) {
    parts.push(connectorText("providers.onepassword.mfa2", { v0: events.mfaSignInCount }));
  }
  if (events.failedMfaSignInCount > 0) {
    parts.push(connectorText("providers.onepassword.failedMFA", { v0: events.failedMfaSignInCount }));
  }
  if (events.mfaEventCount > 0) {
    parts.push(connectorText("providers.onepassword.mfaEvents", { count: events.mfaEventCount, amount: formatCount(events.mfaEventCount) }));
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

function mfaEventActionLabel(action: string): string {
  switch (action) {
    case "user.mfa.create":
      return connectorText("providers.onepassword.mfaSetUp");
    case "user.mfa.disable":
      return connectorText("providers.onepassword.mfaDisabled");
    case "user.mfa.update":
      return connectorText("providers.onepassword.mfaUpdated");
    case "account.mfa.disable":
      return connectorText("providers.onepassword.accountWideMFADisabled");
    default:
      return connectorText("providers.onepassword.mfaEvent");
  }
}

function EventMetadataCell({ events }: { events: OnepasswordUserEventMetadata }) {
  const { t } = useTranslation("evidence-connectors");
  const summary = eventSummaryLine(events);
  if (!summary) {
    return <Text color="secondary">{t("providers.onepassword.noEventsInWindow")}</Text>;
  }
  const lastSeen = events.lastMfaSignInAt
    ? <>{t("providers.onepassword.lastMFA")} <DateText value={events.lastMfaSignInAt} withTime /></>
    : events.lastSignInAt
      ? <>{t("providers.onepassword.lastSignIn")} <DateText value={events.lastSignInAt} withTime /></>
      : events.lastMfaEventAt
        ? <>{t("providers.onepassword.lastMFAEvent")} <DateText value={events.lastMfaEventAt} withTime /></>
        : null;
  const action = events.lastMfaEventAction ? mfaEventActionLabel(events.lastMfaEventAction) : null;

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
      ? connectorText("providers.onepassword.noRunYetReconnect1PasswordToCompareVault")
      : connectorText("providers.onepassword.noRunYetChooseRunNowToRead3");
  }
  if (run.failure !== null) {
    return connectorText("providers.onepassword.theLatestRunCouldNotAuthenticateWith1Password2");
  }
  if (connection.health === "revoked") {
    return connectorText("providers.onepassword.1passwordRefusedTheOAuthCredentialsSoWorkforceEnrollment");
  }
  if (run.assessment.scimUnsupported) {
    return connectorText("providers.onepassword.automatedAccountProvisioningFromYourIdentityProviderSCIM2");
  }
  if (connection.scopes.some((scope) => scope.granted === false)) {
    return connectorText("providers.onepassword.1passwordRefusedARequiredReadScopeSoWorkforce");
  }
  if (run.assessment.coverageReasons.includes("rate_limit")) {
    return connectorText("providers.onepassword.1passwordRateLimitedTheLatestRunSoWorkforce");
  }
  if (run.assessment.coverageReasons.includes("pagination_gap")) {
    return connectorText("providers.onepassword.the1PasswordListingEndedEarlySoWorkforceEnrollment");
  }
  if (isMissingOrIncompleteRoster(connection)) {
    return run.assessment.rosterSource
      ? connectorText("providers.onepassword.theLatestHRPeopleRosterFromIsIncomplete2", { v0: run.assessment.rosterSource })
      : connectorText("providers.onepassword.noHRPeopleRosterIsRecordedForThis");
  }
  return connectorText("providers.onepassword.theLatestRunDidNotRead1PasswordUsers2");
}

function PeopleTable({ people }: { people: readonly OnepasswordPersonResult[] }) {
  const { t } = useTranslation("evidence-connectors");
  const personCell = (item: OnepasswordPersonResult) => (
    <TightStack>
      <Text weight="semibold"><BreakAtSeparators value={personTitle(item)} /></Text>
      <InlineFacts
        items={[
          HR_STATUS_LABELS[item.hrStatus],
          item.endDate ? <>{t("providers.common.left")} <DateText value={item.endDate} /></> : null,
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
      return <Text color="secondary">{t("providers.onepassword.noVaultAccount")}</Text>;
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
    header: t("providers.common.person"),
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
    { key: "person", header: t("providers.common.person"), width: proportional(1.4, { minWidth: 0 }), renderCell: personCell },
    { key: "account", header: t("providers.onepassword.1passwordAccount"), width: proportional(1.2, { minWidth: 0 }), renderCell: accountCell },
    {
      key: "events",
      header: t("providers.onepassword.mfaAndSignInEvents"),
      width: proportional(1.3, { minWidth: 0 }),
      renderCell: (item) => <EventMetadataCell events={item.events} />,
    },
    { key: "standing", header: t("providers.common.status"), width: proportional(1.0, { minWidth: 0 }), renderCell: standingCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.onepassword.1passwordWorkforceEnrollmentAndLeavers")}
      data={people}
      idKey="personId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function unmatchedStandingCell(standing: OnepasswordUnmatchedStanding | undefined) {
  return <LifecycleText kind="onepassword_unmatched_standing" state={standing ?? "recorded_only"} />;
}

function approvedFactText(approved: readonly string[] | null): string {
  if (approved === null) return connectorText("providers.common.notSet");
  if (approved.length === 0) return connectorText("providers.common.none");
  return connectorText("providers.onepassword.accounts", { count: approved.length, amount: formatCount(approved.length) });
}

function UnmatchedAccountsTable({ accounts }: { accounts: readonly OnepasswordUnmatchedAccount[] }) {
  const { t } = useTranslation("evidence-connectors");
  const titleOf = (account: OnepasswordUnmatchedAccount) => account.displayName?.trim() || account.email;

  const narrowColumns: TableColumn<OnepasswordUnmatchedAccount>[] = [{
    key: "account",
    header: t("providers.onepassword.1passwordAccount"),
    width: proportional(1),
    renderCell: (account) => (
      <TightStack>
        <Text weight="semibold"><BreakAtSeparators value={titleOf(account)} /></Text>
        <InlineFacts
          items={[
            account.displayName?.trim() ? <BreakAtSeparators value={account.email} /> : null,
            vaultStateText(account.state, account.rawState),
            eventSummaryLine(account.events) ?? t("providers.onepassword.noEventsInWindow"),
          ]}
        />
        {unmatchedStandingCell(account.standing)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<OnepasswordUnmatchedAccount>[] = [
    {
      key: "account",
      header: t("providers.onepassword.1passwordAccount"),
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
      header: t("providers.common.created"),
      width: proportional(0.85, { minWidth: 0 }),
      renderCell: (account) => (
        account.createTime ? <DateText value={account.createTime} /> : <Text color="secondary">{t("providers.common.notReported")}</Text>
      ),
    },
    {
      key: "events",
      header: t("providers.onepassword.mfaAndSignInEvents"),
      width: proportional(1.25, { minWidth: 0 }),
      renderCell: (account) => <EventMetadataCell events={account.events} />,
    },
    {
      key: "standing",
      header: t("providers.common.status"),
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (account) => unmatchedStandingCell(account.standing),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.onepassword.accountsWithNoHRRosterMatch")}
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
  const { t } = useTranslation("evidence-connectors");
  const { parameters, latestRun: run } = connection;
  const completedAssessment = run && run.failure === null && hasCompleteCollection(run.assessment)
    ? run.assessment
    : null;
  const people = completedAssessment ? completedAssessment.people : [];
  const unmatchedAccounts = completedAssessment ? completedAssessment.unmatchedAccounts : [];

  return (
    <Region
      title={t("providers.onepassword.workforceEnrollmentAndLeavers")}
      description={t("providers.onepassword.hrPeopleMatchedByWorkEmailAgainst1Password")}
      actions={<ActionLink href={testRecordHref(ONEPASSWORD_RULE_ID, "settings")} label={t("providers.common.testSettings2")} />}
    >
      <Facts placement="page" aria-label={t("providers.onepassword.enrollmentAndLeaverParameters")}>
        <MetadataListItem label={t("providers.onepassword.hrPeopleRoster")}>{rosterFactText(run)}</MetadataListItem>
        <MetadataListItem label={t("providers.onepassword.leaverGracePeriod")}>{daysText(parameters.leaverGraceDays)}</MetadataListItem>
        <MetadataListItem label={t("providers.onepassword.approvedUnmatched")}>
          {approvedFactText(parameters.approvedUnmatchedAccounts)}
        </MetadataListItem>
        {completedAssessment && (
          <MetadataListItem label={t("providers.onepassword.activeEnrolled")}>
            {t("providers.common.of2", { v0: formatCount(completedAssessment.activeEnrolled), v1: formatCount(completedAssessment.activePeople) })}
          </MetadataListItem>
        )}
        {completedAssessment && (
          <MetadataListItem label={t("providers.onepassword.leaversSuspendedOrAbsent")}>
            {t("providers.common.of2", { v0: formatCount(completedAssessment.leaversSatisfied), v1: formatCount(completedAssessment.leaversTotal) })}
          </MetadataListItem>
        )}
      </Facts>

      {!completedAssessment ? (
        <Text color="secondary">{notEvaluatedReason(connection)}</Text>
      ) : people.length > 0 ? (
        <PeopleTable people={people} />
      ) : (
        <Text color="secondary">{t("providers.onepassword.noActivePeopleOrLeaversInScopeIn")}</Text>
      )}

      {unmatchedAccounts.length > 0 && (
        <Region
          level={3}
          title={t("providers.onepassword.accountsWithNoHRRosterMatch")}
          meta={t("providers.onepassword.accounts", { count: unmatchedAccounts.length, amount: formatCount(unmatchedAccounts.length) })}
          description={t("providers.onepassword.activeAccountsWithNoHRMatchFailUnless")}
        >
          <UnmatchedAccountsTable accounts={unmatchedAccounts} />
        </Region>
      )}
    </Region>
  );
}
