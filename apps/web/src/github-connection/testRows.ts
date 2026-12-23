import type { ConnectorTestRow } from "../connectors/connectorTestRow";
import { connectorText } from "../connectors/connectorText";
import { summarizeTargets } from "../connectors/targetResults";
import { featureOffReason, reasonText as catalogReasonText, testEntryNotNeeded } from "../test-catalog/display";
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

/** The tests of one repository. */
export function targetRows(target: TestTarget): ConnectorTestRow[] {
  return target.tests.map((test) => ({
    ruleId: test.ruleId,
    title: test.title,
    result: test.outcome,
    coverageReasons: test.coverageReasons,
    checkedAt: test.checkedAt,
    checkId: test.checkId,
    checkLabel: connectorText("providers.github.openTheCheck", { v0: test.title }),
  }));
}

/** Why a row has insufficient evidence: each reason once, in the settings run's words where that run read the test. */
export function gapOf(tests: readonly SettingsTest[]) {
  return (row: ConnectorTestRow): string | null => {
    if (row.result !== "insufficient_evidence") return null;
    const read = tests.filter((test) => test.ruleId === row.ruleId && test.outcome === "insufficient_evidence");
    const gaps = [...new Set(read.map(testGap))].filter((gap) => gap !== null);
    if (gaps.length > 0) return gaps.join(" ");
    return row.coverageReasons?.length ? catalogReasonText([...row.coverageReasons]) : null;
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

/**
 * Every GitHub test the workspace follows, once, over the organization and the selected repositories. The catalogue
 * decides what counts, so this page and Tests agree: a pass lapses with age or a disconnect, and a selected repository
 * without a current result keeps a test from passing.
 */
export function githubTestRows(report: SettingsReport | undefined, entries: readonly TestCatalogEntry[]): ConnectorTestRow[] {
  const selected = report && new Set(report.repositories.map((repository) => repository.targetId));
  return entries.filter((entry) => entry.provider === "github" && !testEntryNotNeeded(entry)).map(({ ruleId, title, scopes }) => {
    const owed = ORGANIZATION_TESTS.has(ruleId) ? undefined : selected;
    // The old result of a repository that was deselected since asks for nothing.
    const relevant = scopes.filter((scope) => !scope.lapsed || !owed || owed.has(scope.targetId));
    const targets = owed ? new Set([...owed, ...relevant.map((scope) => scope.targetId)]).size : Math.max(relevant.length, 1);
    const [only] = relevant;
    const insufficient = relevant.filter((scope) => !scope.lapsed && scope.result === "insufficient_evidence");
    const reasons = {
      coverageReasons: [...new Set(insufficient.flatMap((scope) => scope.coverageReasons))],
      unsetSettings: [...new Set(insufficient.flatMap((scope) => scope.unsetSettings ?? []))],
      overlappingSettings: [...new Set(insufficient.flatMap((scope) => scope.overlappingSettings ?? []))],
    };
    if (!only || targets > 1) return { ...summarizeTargets({ ruleId, title }, relevant, targets), ...reasons };
    return {
      ruleId,
      title,
      result: only.lapsed ? "not_run" : only.result,
      isLapsed: only.lapsed,
      facts: [only.targetName],
      ...reasons,
      checkedAt: only.checkedAt,
      checkId: only.checkId,
      checkLabel: connectorText("providers.github.openTheCheck", { v0: title }),
    };
  });
}
