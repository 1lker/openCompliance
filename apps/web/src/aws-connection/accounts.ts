import { i18n } from "../i18n";
import { connectorText } from "../connectors/connectorText";
import type { ConnectorTestRow } from "../connectors/ConnectorTestsTable";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { AwsAccount, AwsConnection, AwsTest } from "./transport";

/** What the page calls an account: its given name, or its ID for the connection's own account. */
export function accountName(account: AwsAccount): string {
  return account.name ?? connectorText("providers.aws.accounts.unnamed", { id: account.accountId });
}

export function nameList(names: readonly string[]): string {
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(names);
}

/** Why a run read nothing of an account, or null when it read the account. */
export function unreadReason(account: AwsAccount): string | null {
  switch (account.latestRun?.failure) {
    case "assume_role_failed":
      return connectorText("providers.aws.theRoleCouldNotBeAssumed");
    case "account_mismatch":
      return connectorText("providers.aws.theRoleBelongsToAnotherAWSAccount");
    case "regions_unreadable":
      return connectorText("providers.aws.theAccountSRegionsCouldNotBeListed");
    default:
      return null;
  }
}

/** The Regions the last run could not read, each account's beside its name once there are several. */
export function unreadRegions(accounts: readonly AwsAccount[]): string {
  return accounts
    .filter((account) => account.latestRun && account.latestRun.unreadRegions.length > 0)
    .map((account) => {
      const regions = account.latestRun?.unreadRegions.join(", ") ?? "";
      return accounts.length > 1 ? `${accountName(account)} (${regions})` : regions;
    })
    .join(", ");
}

/**
 * One test's row over every account: the result the server combined, the check of the account that decided it, and,
 * once there are several accounts, which of them failed or gave too little evidence.
 */
export function testRow(test: AwsTest, connection: AwsConnection): ConnectorTestRow {
  const accounts = new Map(connection.accounts.map((account) => [account.accountId, account]));
  const several = accounts.size > 1;
  const names = (accountIds: readonly string[]) => nameList(accountIds.flatMap((id) => {
    const account = accounts.get(id);
    return account ? [accountName(account)] : [];
  }));
  const withOutcome = (outcome: string) =>
    test.accounts.filter(({ check }) => check?.outcome === outcome).map(({ accountId }) => accountId);
  const deciding = test.accounts.find(({ check }) => check && check.outcome === test.result)
    ?? test.accounts.find(({ check }) => check);
  const check = deciding?.check ?? null;
  const failed = withOutcome("failed");
  // An account no run has read yet is missing evidence too, once another account has a result.
  const undecided = test.result === null ? [] : test.accounts
    .filter((account) => !account.check || account.check.outcome === "insufficient_evidence")
    // The page's opening sentence and the account's own row say that no run could read it.
    .filter(({ accountId }) => !accounts.get(accountId)?.latestRun?.failure)
    .map(({ accountId }) => accountId);
  const notRead = test.accounts.flatMap(({ accountId, check: read }) => {
    if (!read || read.unreadRegions.length === 0) return [];
    const regions = read.unreadRegions.join(", ");
    return [several ? `${names([accountId])} (${regions})` : regions];
  });
  return {
    ruleId: test.ruleId,
    title: test.title,
    // The rule reads as a fact, so it stands only where nothing contradicts it.
    summary: test.result === "failed" || test.result === "insufficient_evidence" ? null : test.statement,
    coverageReasons: check?.coverageReasons,
    coverage: test.accounts.some((account) => account.check?.coverage === "partial") ? "partial" : null,
    result: (test.result ?? "not_run") as CheckResult,
    checkId: check?.checkId ?? null,
    checkedAt: check && deciding ? accounts.get(deciding.accountId)?.latestRun?.finishedAt ?? null : null,
    // One check's finding would speak for a single account.
    finding: failed.length > 1 ? connectorText("providers.aws.accounts.failedIn", { names: names(failed) }) : undefined,
    facts: [
      several && failed.length === 1 ? connectorText("providers.aws.accounts.failedIn", { names: names(failed) }) : null,
      several && undecided.length > 0
        ? connectorText("providers.aws.accounts.undecidedIn", { names: names(undecided) })
        : null,
      notRead.length > 0 ? `${connectorText("providers.aws.notRead")} ${notRead.join(", ")}` : null,
    ],
  };
}
