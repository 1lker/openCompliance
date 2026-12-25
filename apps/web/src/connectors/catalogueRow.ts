import { testTitle } from "../i18n/testTitles";
import { translate } from "../i18n/securityOperations";
import { isUnreadTarget, testEntryLapsed, testEntryResult } from "../test-catalog/display";
import type { TestCatalogEntry } from "../test-catalog/transport";
import type { ConnectorTestRow } from "./connectorTestRow";
import { connectorText } from "./connectorText";
import { latestCheckedAt } from "./exampleConnector";
import { targetCountsText } from "./targetResults";

/**
 * A test's title without the connector's own name in front of it: on CrowdStrike Falcon's page "CrowdStrike Falcon
 * sensor coverage of managed computers" reads "Sensor coverage of managed computers". The page title names the
 * connector once; a name inside the sentence stays.
 */
export function titleWithoutProvider(title: string, provider: string) {
  if (title.length <= provider.length + 1 || !title.toLowerCase().startsWith(`${provider.toLowerCase()} `)) return title;
  const rest = title.slice(provider.length + 1);
  return rest.charAt(0).toUpperCase() + rest.slice(1);
}

/** A test as the Tests screen counts it, for a page that has no result of its own to show. */
export function catalogueRow(entry: TestCatalogEntry, providerName: string): ConnectorTestRow {
  const result = testEntryResult(entry) ?? "not_run";
  // A newer pass in another scope must not link a failure to the wrong check.
  const deciding = entry.scopes.filter((item) => item.result === result && !item.lapsed)
    .sort((a, b) => b.checkedAt.localeCompare(a.checkedAt));
  // A target no run has read yet has no day, check or reason of its own, and the next run settles it.
  const readOnes = deciding.filter((item) => !isUnreadTarget(item));
  const scope = readOnes[0];
  // The day opens the newest check only, so the row says that other targets need someone too.
  const counted = entry.scopes.filter((item) => !item.lapsed).map((item) => item.result);
  const isOneOfSeveral = counted.filter((item) => item === "failed" || item === "insufficient_evidence").length > 1;
  return {
    ruleId: entry.ruleId,
    title: titleWithoutProvider(testTitle(entry.title), providerName),
    result,
    isLapsed: testEntryLapsed(entry) || (result === "not_run" && (entry.scopes.length > 0 || entry.hasPastRuns)),
    // Also while the source is not connected, so that connecting it moves no test to another group.
    isUncounted: entry.needed === false,
    checkedAt: scope?.checkedAt ?? (deciding.length > 0 ? null : latestCheckedAt([entry])),
    checkId: scope?.checkId ?? null,
    permissions: entry.permissions,
    ...(scope && isOneOfSeveral && {
      facts: [targetCountsText(counted)],
      checkLabel: `${connectorText("providers.common.openCheck")} · ${scope.targetName}`,
    }),
    ...(!scope && deciding.length > 0 && {
      facts: [deciding.length === 1 ? deciding[0]!.targetName : targetCountsText(counted), translate("tests.notReadYet")],
    }),
    coverageReasons: [...new Set(readOnes.flatMap((item) => item.coverageReasons))],
    unsetSettings: [...new Set(deciding.flatMap((item) => item.unsetSettings ?? []))],
    overlappingSettings: [...new Set(deciding.flatMap((item) => item.overlappingSettings ?? []))],
    coverage: scope?.coverage === "partial" ? "partial" : null,
  };
}
