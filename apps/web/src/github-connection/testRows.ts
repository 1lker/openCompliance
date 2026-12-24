import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { connectorText } from "../connectors/connectorText";
import { summarizeTargets } from "../connectors/targetResults";
import { CHANGE_APPROVAL_TEST } from "../test-catalog/constants";
import { featureOffReason, isUnreadTarget, scopeReason, testEntryNotNeeded } from "../test-catalog/display";
import type { TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import { permissionName, type CoverageReason, type SettingsReport, type SettingsTest, type TestTarget } from "./testResults";

/** A repository whose settings are tested: one the workspace selected. */
export type TestedRepository = Pick<TestTarget, "targetId" | "name">;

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
  get everything_left_out() { return connectorText("connectors.everythingLeftOut"); },
};

/** What a settings run recorded beside a result, in the words the person acts on. */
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

/** One repository's result of a test. */
export type RepositoryTestRow = ConnectorTestRow;

/** Why the targets with this result have it: in the settings run's words where that run read the test, else the catalogue's. */
function reasonFor(ruleId: string, result: CheckResult, scopes: readonly TestScopeState[], tests: readonly SettingsTest[]): string | null {
  if (result !== "failed" && result !== "insufficient_evidence") return null;
  const read = tests.filter((test) => test.ruleId === ruleId && test.outcome === result);
  const gaps = [...new Set(read.map(testGap))].filter((gap) => gap !== null);
  if (gaps.length > 0) return gaps.join(" ");
  const recorded = scopes
    .filter((scope) => !scope.lapsed && scope.result === result)
    // A failure needs no reason, unless the run recorded what it could not read beside it.
    .filter((scope) => result === "insufficient_evidence" || scope.coverageReasons.length > 0)
    .map((scope) => scopeReason(scope, ruleId));
  return [...new Set(recorded)].filter(Boolean).join(". ") || null;
}

/** What a run could not see, for the steps that would settle it. */
function recordedGaps(scopes: readonly TestScopeState[]) {
  const insufficient = scopes.filter((scope) => !scope.lapsed && scope.result === "insufficient_evidence");
  return {
    coverageReasons: [...new Set(insufficient.filter((scope) => !isUnreadTarget(scope)).flatMap((scope) => scope.coverageReasons))],
    unsetSettings: [...new Set(insufficient.flatMap((scope) => scope.unsetSettings ?? []))],
    overlappingSettings: [...new Set(insufficient.flatMap((scope) => scope.overlappingSettings ?? []))],
  };
}

/** One target's own result, or that it has none that counts. */
function targetRow({ ruleId, title }: TestCatalogEntry, scope: TestScopeState | undefined, tests: readonly SettingsTest[]): ConnectorTestRow {
  const scopes = scope ? [scope] : [];
  const result = !scope || scope.lapsed ? "not_run" : scope.result;
  return {
    ruleId,
    title,
    result,
    isLapsed: scope?.lapsed,
    reason: reasonFor(ruleId, result, scopes, tests),
    ...recordedGaps(scopes),
    checkedAt: scope && !isUnreadTarget(scope) ? scope.checkedAt : null,
    checkId: scope?.checkId ?? null,
    checkLabel: connectorText("providers.github.openTheCheck", { v0: title }),
  };
}

/** The tests that read the organization once, not each repository. */
const ORGANIZATION_TESTS: ReadonlySet<string> = new Set([
  "github.org-2fa-required",
  "github.members-without-2fa",
  "github.outside-collaborators-without-2fa",
  "github.org-owners-approved",
  "github.accounts-linked-to-current-people",
  "github.default-code-security-configuration",
]);

const githubEntries = (entries: readonly TestCatalogEntry[]) => entries.filter((entry) => entry.provider === "github");

/**
 * Every GitHub test once, over the organization and the selected repositories. The catalogue
 * decides which results count: a pass lapses with age or a disconnect. A selected repository without a result that
 * counts keeps a test from passing, here as on the Tests page.
 */
export function githubTestRows(
  report: SettingsReport | undefined,
  entries: readonly TestCatalogEntry[],
  repositories: readonly TestedRepository[] | undefined,
): ConnectorTestRow[] {
  const selected = repositories && new Set(repositories.map((repository) => repository.targetId));
  const isSelected = (targetId: string) => !selected || selected.has(targetId);
  const read = report ? [
    ...report.repositories.filter((target) => isSelected(target.targetId)),
    ...(report.organization ? [report.organization] : []),
  ].flatMap((target) => target.tests) : [];
  return githubEntries(entries).map((entry) => {
    const { ruleId, title, scopes } = entry;
    const isUncounted = testEntryNotNeeded(entry);
    const owed = ORGANIZATION_TESTS.has(ruleId) ? undefined : selected;
    // The old result of a repository that was deselected since asks for nothing.
    const relevant = scopes.filter((scope) => !scope.lapsed || !owed || owed.has(scope.targetId));
    const targets = owed ? new Set([...owed, ...relevant.map((scope) => scope.targetId)]).size : Math.max(relevant.length, 1);
    const [only] = relevant;
    if (only && targets === 1) return { ...targetRow(entry, only, read), facts: [only.targetName], isUncounted };
    const summary = summarizeTargets({ ruleId, title }, relevant.map((scope) => isUnreadTarget(scope) ? { ...scope, checkedAt: null } : scope), targets);
    return {
      ...summary,
      isLapsed: summary.isLapsed || (summary.result === "not_run" && entry.hasPastRuns),
      isUncounted,
      ...recordedGaps(relevant),
      reason: reasonFor(ruleId, summary.result ?? "not_run", relevant, read),
    };
  });
}

/**
 * The settings tests of one repository, by the same rules as the page's own list. A test the workspace does not follow
 * stays readable and says that it counts nowhere.
 */
export function repositoryTestRows(
  repository: TestedRepository,
  report: SettingsReport | undefined,
  entries: readonly TestCatalogEntry[],
): RepositoryTestRow[] {
  const read = report?.repositories.find((target) => target.targetId === repository.targetId)?.tests ?? [];
  return githubEntries(entries)
    .filter(({ ruleId }) => !ORGANIZATION_TESTS.has(ruleId) && ruleId !== CHANGE_APPROVAL_TEST)
    .flatMap((entry) => {
      const scope = entry.scopes.find((item) => item.targetId === repository.targetId);
      const row = targetRow(entry, scope, read);
      if (!testEntryNotNeeded(entry)) return [row];
      return scope ? [{ ...row, isUncounted: true }] : [];
    });
}
