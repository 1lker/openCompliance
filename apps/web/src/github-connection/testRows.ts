import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { connectorText } from "../connectors/connectorText";
import { summarizeTargets } from "../connectors/targetResults";
import { featureOffReason, reasonText as catalogReasonText } from "../test-catalog/display";
import type { TestCatalogEntry } from "../test-catalog/transport";
import { permissionName, type CoverageReason, type SettingsReport, type SettingsTest, type TestTarget } from "./testResults";

const reasonText: Record<CoverageReason, string> = {
  get missing_permission() { return connectorText("providers.github.githubRefusedTheRead"); },
  get pagination_gap() { return connectorText("providers.github.githubDidNotReturnEveryPage"); },
  get rate_limit() { return connectorText("providers.github.githubLimitedRequests"); },
  get source_unavailable() { return connectorText("providers.github.githubCouldNotBeReadOrDidNot"); },
  get credential_refused() { return connectorText("connectors.savedCredentialRefused"); },
  get out_of_licence() { return connectorText("providers.github.theSettingIsNotAvailableOnThePlan"); },
  get unconfirmed_roster() { return connectorText("providers.github.aRosterDifferenceIsNotYetDecided"); },
  get setting_not_set() { return connectorText("providers.github.aTestSettingIsNotSetSetIt"); },
  get overlapping_settings() { return connectorText("providers.github.testSettingsOverlapMakeThemDisjointOnThis"); },
  get no_people_roster() { return connectorText("connectors.noPeopleRoster"); },
  get not_stated() { return connectorText("connectors.notStated"); },
  get not_in_use() { return connectorText("connectors.notInUse"); },
  get too_early() { return connectorText("connectors.tooEarly"); },
  get contradictory() { return connectorText("connectors.contradictory"); },
};

/** Why a result is insufficient, in the words the person acts on. */
function testGap(test: SettingsTest) {
  if (test.missingPermissions.length > 0) {
    return connectorText("providers.github.acceptPermissions", {
      permissions: test.missingPermissions.map(permissionName).join(connectorText("providers.github.andJoin")),
    });
  }
  const reason = test.coverageReasons.find((item) => item !== "missing_permission") ?? test.coverageReasons[0];
  if (reason) return reasonText[reason];
  const offReason = test.outcome === "insufficient_evidence" && test.coverage === "complete"
    ? featureOffReason(test.ruleId)
    : undefined;
  return offReason ? `${offReason}.` : null;
}

/** The tests of one repository or of the organization. */
export function targetRows(target: TestTarget): ConnectorTestRow[] {
  return target.tests.map((test) => ({
    ruleId: test.ruleId,
    title: test.title,
    result: test.outcome,
    checkedAt: test.checkedAt,
    checkId: test.checkId,
    checkLabel: connectorText("providers.github.openTheCheck", { v0: test.title }),
  }));
}

/** Why a row is short of decided: said once for all its targets, and left out where they differ. */
export function gapOf(tests: readonly SettingsTest[], entries: readonly TestCatalogEntry[] = []) {
  return (row: ConnectorTestRow): string | null => {
    const gaps = new Set(tests
      .filter((test) => test.ruleId === row.ruleId && test.outcome === "insufficient_evidence")
      .map(testGap));
    if (gaps.size > 0) return gaps.size === 1 ? [...gaps][0]! : null;
    const reasons = entries.find((entry) => entry.ruleId === row.ruleId)?.scopes.flatMap((scope) => scope.coverageReasons) ?? [];
    return tests.some((test) => test.ruleId === row.ruleId) || reasons.length === 0 ? null : catalogReasonText([...new Set(reasons)]);
  };
}

/**
 * Every GitHub test once, over the organization and the selected repositories: the settings tests of the last run, and
 * from the catalogue what that run does not cover (the change approvals) or has not read yet.
 */
export function githubTestRows(report: SettingsReport | undefined, entries: readonly TestCatalogEntry[]): ConnectorTestRow[] {
  const targets = report ? [...report.repositories, ...(report.organization ? [report.organization] : [])] : [];
  const rows = new Map<string, ConnectorTestRow>();
  for (const { ruleId, title } of targets.flatMap((target) => target.tests)) {
    if (rows.has(ruleId)) continue;
    const read = targets.filter((target) => target.tests.some((test) => test.ruleId === ruleId));
    const only = read.length === 1 ? read[0] : undefined;
    // An organization's test has one target; a repository's test is still owed by every selected repository.
    const owed = only && only === report?.organization ? 1 : report!.repositories.length;
    rows.set(ruleId, only && owed === 1
      ? { ...targetRows(only).find((row) => row.ruleId === ruleId)!, facts: [only.name] }
      : summarizeTargets({ ruleId, title }, read.flatMap((target) => target.tests)
        .filter((test) => test.ruleId === ruleId)
        .map((test) => ({ result: test.outcome, checkedAt: test.checkedAt })), owed));
  }
  for (const { provider, ruleId, title, scopes } of entries) {
    if (provider !== "github" || rows.has(ruleId)) continue;
    const counted = scopes.filter((scope) => !scope.lapsed);
    const only = counted.length === 1 ? counted[0] : undefined;
    rows.set(ruleId, only
      ? { ruleId, title, result: only.result, checkedAt: only.checkedAt, checkId: only.checkId }
      : summarizeTargets({ ruleId, title }, counted, counted.length));
  }
  return [...rows.values()];
}
