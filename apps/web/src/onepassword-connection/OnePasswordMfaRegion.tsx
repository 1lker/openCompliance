import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { StatusMark, type StatusForm } from "../ui/status/StatusMark";
import {
  ONEPASSWORD_MFA_RULE_ID,
  type OnepasswordConnection,
  type OnepasswordMfaAccountResult,
  type OnepasswordMfaAccountStanding,
  type OnepasswordMfaAssessment,
  type OnepasswordVaultState,
} from "./transport";

const DEFAULT_LOOKBACK_DAYS = 120;

const VAULT_STATE_LABELS: Readonly<Record<OnepasswordVaultState, string>> = {
  active: "Active vault",
  suspended: "Suspended vault",
  unknown: "Vault state unknown",
};

const MFA_STANDING_SPEC: Readonly<Record<OnepasswordMfaAccountStanding, { form: Exclude<StatusForm, "badge">; label: string }>> = {
  no_disable_event: { form: "on", label: "No disable event" },
  reenrolled: { form: "done", label: "Re-enrolled" },
  mfa_disabled: { form: "failure", label: "MFA disabled" },
  timestamp_ambiguous: { form: "attention", label: "Timestamps missing" },
  vault_state_unknown: { form: "attention", label: "Vault state unknown" },
  inactive_suspended: { form: "plain", label: "Suspended" },
  sso_enforced: { form: "plain", label: "SSO enforced" },
  sso_setting_not_set: { form: "attention", label: "SSO setting not set" },
};

function ssoText(ssoEnforced: boolean | null): string {
  if (ssoEnforced === null) return "Not set";
  return ssoEnforced ? "Enforced" : "Not enforced";
}

function vaultStateText(state: OnepasswordVaultState, rawState: string | null): string {
  if (state === "unknown" && rawState) return `Unknown (${rawState})`;
  return VAULT_STATE_LABELS[state];
}

function standingCell(standing: OnepasswordMfaAccountStanding) {
  const spec = MFA_STANDING_SPEC[standing];
  return <StatusMark form={spec.form} label={spec.label} />;
}

function mfaEventSummary(account: OnepasswordMfaAccountResult): string | null {
  const parts: string[] = [];
  if (account.mfaDisableCount > 0) {
    parts.push(`${account.mfaDisableCount} ${account.mfaDisableCount === 1 ? "disable" : "disables"}`);
  }
  if (account.mfaCreateCount > 0) {
    parts.push(`${account.mfaCreateCount} ${account.mfaCreateCount === 1 ? "re-enrolment" : "re-enrolments"}`);
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

function mfaEventsCell(account: OnepasswordMfaAccountResult) {
  const summary = mfaEventSummary(account);
  if (!summary) {
    return <Text color="secondary">No disable or re-enrolment events</Text>;
  }
  const detailItems = [
    account.lastMfaDisableAt ? <>Disabled <DateText value={account.lastMfaDisableAt} withTime /></> : null,
    account.lastMfaCreateAt ? <>Re-enrolled <DateText value={account.lastMfaCreateAt} withTime /></> : null,
    account.accountMfaDisableApplied ? "Includes account-level disable" : null,
  ];
  return (
    <TightStack>
      <Text>{summary}</Text>
      <InlineFacts items={detailItems} />
    </TightStack>
  );
}

function MfaAccountsTable({ accounts }: { accounts: readonly OnepasswordMfaAccountResult[] }) {
  const titleOf = (account: OnepasswordMfaAccountResult) => account.displayName?.trim() || account.email;

  const narrowColumns: TableColumn<OnepasswordMfaAccountResult>[] = [{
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
            mfaEventSummary(account),
          ]}
        />
        {standingCell(account.standing)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<OnepasswordMfaAccountResult>[] = [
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
      key: "events",
      header: "120-day MFA events",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: mfaEventsCell,
    },
    {
      key: "standing",
      header: "Status",
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (account) => standingCell(account.standing),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="1Password active-account MFA events"
      data={accounts}
      idKey="userId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function unattributedDisableText(mfa: OnepasswordMfaAssessment): string | null {
  const count = mfa.unattributedUserMfaDisableEvents;
  if (count <= 0 || mfa.outcome === "not_applicable") return null;
  const subject = count === 1 ? "1 MFA-disable event" : `${count} MFA-disable events`;
  if (mfa.outcome === "insufficient_evidence" && mfa.missingParameters.length === 0) {
    return `${subject} had no user ID or email and left this check undecided.`;
  }
  return `${subject} had no user ID or email.`;
}

function notEvaluatedText(connection: OnepasswordConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? "No run yet. Reconnect 1Password to inspect 120-day MFA-disable events."
      : "No run yet. Choose Run now to inspect 120-day MFA-disable events.";
  }
  if (run.failure !== null || connection.health === "revoked") {
    return "The latest run could not authenticate with 1Password, so MFA-disable events were not evaluated.";
  }
  if (!run.mfaAssessment) {
    return "Run again to evaluate active accounts against 120-day MFA-disable events.";
  }
  if (run.mfaAssessment.scimUnsupported) {
    return "SCIM automated provisioning is active, so active accounts could not be listed to evaluate MFA-disable events.";
  }
  return "The latest run did not read 1Password users and audit events in full, so MFA-disable events were not evaluated.";
}

/**
 * Resolved SSO setting and 120-day active-account MFA-disable evaluation for
 * `onepassword-mfa-not-disabled@1`.
 */
export default function OnePasswordMfaRegion({ connection }: { connection: OnepasswordConnection }) {
  const run = connection.latestRun;
  const mfa = run
    && run.failure === null
    && connection.health !== "revoked"
    && run.mfaAssessment
    && hasCompleteCollection(run.mfaAssessment)
    ? run.mfaAssessment
    : null;
  const lookbackDays = mfa?.lookbackDays ?? run?.mfaAssessment?.lookbackDays ?? DEFAULT_LOOKBACK_DAYS;
  const ssoEnforced = connection.mfaParameters.ssoEnforced;
  const accountDisables = mfa?.accountMfaDisabledEvents ?? 0;
  const notApplicable = mfa?.outcome === "not_applicable";
  const unattributedNote = mfa ? unattributedDisableText(mfa) : null;

  return (
    <Region
      title="MFA disable events"
      description="Active accounts checked for MFA disables not set up again."
      actions={<Link href={testRecordHref(ONEPASSWORD_MFA_RULE_ID, "settings")} hasUnderline>Test settings</Link>}
    >
      <Facts placement="page" aria-label="MFA disable check parameters">
        <MetadataListItem label="Unlock with SSO">{ssoText(ssoEnforced)}</MetadataListItem>
        <MetadataListItem label="Audit lookback">{`${lookbackDays} days`}</MetadataListItem>
        {mfa && <MetadataListItem label="Active accounts">{String(mfa.activeAccounts)}</MetadataListItem>}
        {mfa && !notApplicable && (
          <MetadataListItem label="Unremediated disables">{String(mfa.activeMfaDisabled)}</MetadataListItem>
        )}
        {mfa && !notApplicable && (
          <MetadataListItem label="Re-enrolled">{String(mfa.activeReenrolled)}</MetadataListItem>
        )}
      </Facts>

      {accountDisables > 0 && (
        <Region
          level={3}
          title="Account MFA-disable events"
          meta={accountDisables === 1 ? "1 event" : `${accountDisables} events`}
        >
          <Text>
            {accountDisables === 1
              ? "1 account-level MFA-disable event ("
              : `${accountDisables} account-level MFA-disable events (`}
            <MachineText as="span"><BreakAtSeparators value="account.mfa.disable" /></MachineText>
            {accountDisables === 1
              ? `) was recorded in the last ${lookbackDays} days.`
              : `) were recorded in the last ${lookbackDays} days.`}
          </Text>
        </Region>
      )}

      {unattributedNote && <Text color="secondary">{unattributedNote}</Text>}

      {!mfa ? (
        <Text color="secondary">{notEvaluatedText(connection)}</Text>
      ) : notApplicable ? (
        <Text color="secondary">
          Unlock with SSO is enforced. Verify MFA on your identity provider connector.
        </Text>
      ) : mfa.accounts.length > 0 ? (
        <MfaAccountsTable accounts={mfa.accounts} />
      ) : (
        <Text color="secondary">No 1Password accounts in scope in the latest run.</Text>
      )}
    </Region>
  );
}
