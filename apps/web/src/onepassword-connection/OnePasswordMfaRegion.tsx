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
import {
  ONEPASSWORD_MFA_RULE_ID,
  type OnepasswordConnection,
  type OnepasswordMfaAccountResult,
  type OnepasswordMfaAccountStanding,
  type OnepasswordMfaAssessment,
  type OnepasswordVaultState,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

const DEFAULT_LOOKBACK_DAYS = 120;

const VAULT_STATE_LABELS: Readonly<Record<OnepasswordVaultState, string>> = {
  get active() { return connectorText("providers.onepassword.activeVault"); },
  get suspended() { return connectorText("providers.onepassword.suspendedVault"); },
  get unknown() { return connectorText("providers.onepassword.vaultStateUnknown"); },
};

function ssoText(ssoEnforced: boolean | null): string {
  if (ssoEnforced === null) return connectorText("providers.common.notSet");
  return ssoEnforced ? connectorText("providers.onepassword.enforced") : connectorText("providers.onepassword.notEnforced");
}

function vaultStateText(state: OnepasswordVaultState, rawState: string | null): string {
  if (state === "unknown" && rawState) return connectorText("providers.onepassword.unknown2", { v0: rawState });
  return VAULT_STATE_LABELS[state];
}

function standingCell(standing: OnepasswordMfaAccountStanding) {
  return <LifecycleText kind="onepassword_mfa_standing" state={standing} />;
}

function mfaEventSummary(account: OnepasswordMfaAccountResult): string | null {
  const parts: string[] = [];
  if (account.mfaDisableCount > 0) {
    parts.push(connectorText("providers.onepassword.mfaDisables", { count: account.mfaDisableCount, amount: formatCount(account.mfaDisableCount) }));
  }
  if (account.mfaCreateCount > 0) {
    parts.push(connectorText("providers.onepassword.mfaReenrollments", { count: account.mfaCreateCount, amount: formatCount(account.mfaCreateCount) }));
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

function mfaEventsCell(account: OnepasswordMfaAccountResult) {
  const summary = mfaEventSummary(account);
  if (!summary) {
    return <Text color="secondary">{connectorText("providers.onepassword.noDisableOrReEnrollmentEvents")}</Text>;
  }
  const detailItems = [
    account.lastMfaDisableAt ? <>{connectorText("providers.common.disabled")} <DateText value={account.lastMfaDisableAt} withTime /></> : null,
    account.lastMfaCreateAt ? <>{connectorText("providers.onepassword.reEnrolled")} <DateText value={account.lastMfaCreateAt} withTime /></> : null,
    account.accountMfaDisableApplied ? connectorText("providers.onepassword.includesAccountWideMFADisable") : null,
  ];
  return (
    <TightStack>
      <Text>{summary}</Text>
      <InlineFacts items={detailItems} />
    </TightStack>
  );
}

function MfaAccountsTable({ accounts }: { accounts: readonly OnepasswordMfaAccountResult[] }) {
  const { t } = useTranslation("evidence-connectors");
  const titleOf = (account: OnepasswordMfaAccountResult) => account.displayName?.trim() || account.email;

  const narrowColumns: TableColumn<OnepasswordMfaAccountResult>[] = [{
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
      key: "events",
      header: t("providers.onepassword.120DayMFAEvents"),
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: mfaEventsCell,
    },
    {
      key: "standing",
      header: t("providers.common.status"),
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (account) => standingCell(account.standing),
    },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.onepassword.1passwordActiveAccountMFAEvents")}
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
  const subject = connectorText("providers.onepassword.mfaDisableEvents", { count, amount: formatCount(count) });
  if (mfa.outcome === "insufficient_evidence" && mfa.missingParameters.length === 0) {
    return connectorText("providers.onepassword.couldNotBeMatchedToA1PasswordAccount", { v0: subject });
  }
  return connectorText("providers.onepassword.couldNotBeMatchedToA1PasswordAccount2", { v0: subject });
}

function notEvaluatedText(connection: OnepasswordConnection): string {
  const run = connection.latestRun;
  if (!run) {
    return connection.disconnected
      ? connectorText("providers.onepassword.noRunYetReconnect1PasswordToInspect120")
      : connectorText("providers.onepassword.noRunYetChooseRunNowToInspect");
  }
  if (run.failure !== null || connection.health === "revoked") {
    return connectorText("providers.onepassword.theLatestRunCouldNotAuthenticateWith1Password");
  }
  if (!run.mfaAssessment) {
    return connectorText("providers.onepassword.runAgainToEvaluateActiveAccountsAgainst120");
  }
  if (run.mfaAssessment.scimUnsupported) {
    return connectorText("providers.onepassword.automatedAccountProvisioningFromYourIdentityProviderSCIM");
  }
  return connectorText("providers.onepassword.theLatestRunDidNotRead1PasswordUsers");
}

/**
 * Resolved SSO setting and 120-day active-account MFA-disable evaluation for
 * `onepassword-mfa-not-disabled@1`.
 */
export default function OnePasswordMfaRegion({ connection }: { connection: OnepasswordConnection }) {
  const { t } = useTranslation("evidence-connectors");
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
      title={t("providers.onepassword.mfaDisableEvents")}
      description={t("providers.onepassword.activeAccountsCheckedForMFADisablesNotSet")}
      actions={<ActionLink href={testRecordHref(ONEPASSWORD_MFA_RULE_ID, "settings")} label={t("providers.common.testSettings2")} />}
    >
      <Facts placement="page" aria-label={t("providers.onepassword.mfaDisableCheckParameters")}>
        <MetadataListItem label={t("providers.onepassword.unlockWithSSO")}>{ssoText(ssoEnforced)}</MetadataListItem>
        <MetadataListItem label={t("providers.onepassword.auditLookback")}>{t("providers.common.days2", { count: lookbackDays, amount: formatCount(lookbackDays) })}</MetadataListItem>
        {mfa && <MetadataListItem label={t("providers.onepassword.activeAccounts")}>{String(mfa.activeAccounts)}</MetadataListItem>}
        {mfa && !notApplicable && (
          <MetadataListItem label={t("providers.onepassword.mfaStillDisabled")}>{String(mfa.activeMfaDisabled)}</MetadataListItem>
        )}
        {mfa && !notApplicable && (
          <MetadataListItem label={t("providers.onepassword.reEnrolled")}>{String(mfa.activeReenrolled)}</MetadataListItem>
        )}
      </Facts>

      {accountDisables > 0 && (
        <Region
          level={3}
          title={t("providers.onepassword.accountWideMFADisabled")}
          meta={t("providers.onepassword.events", { count: accountDisables, amount: formatCount(accountDisables) })}
        >
          <Text>
            {accountDisables === 1
              ? t("providers.onepassword.accountWideMFAWasDisabledOnceInThe", { v0: lookbackDays })
              : t("providers.onepassword.accountWideMFAWasDisabledTimesInThe", { v0: accountDisables, v1: lookbackDays })}
          </Text>
        </Region>
      )}

      {unattributedNote && <Text color="secondary">{unattributedNote}</Text>}

      {!mfa ? (
        <Text color="secondary">{notEvaluatedText(connection)}</Text>
      ) : notApplicable ? (
        <Text color="secondary">
          {t("providers.onepassword.unlockWithSSOIsEnforcedVerifyMFAOn")}
        </Text>
      ) : mfa.accounts.length > 0 ? (
        <MfaAccountsTable accounts={mfa.accounts} />
      ) : (
        <Text color="secondary">{t("providers.onepassword.no1PasswordAccountsInScopeInTheLatest")}</Text>
      )}
    </Region>
  );
}
