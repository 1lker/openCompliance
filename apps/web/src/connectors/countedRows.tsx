import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useLayoutEffect, useRef, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { withRequestTimeout } from "../shared/timeouts";
import { translate } from "../i18n/securityOperations";
import { isUnreadTarget } from "../test-catalog/display";
import { testCatalogKey } from "../test-catalog/queries";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { PageFailure } from "../ui/layout";
import { CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { catalogueRow } from "./catalogueRow";
import type { ConnectorTestRow } from "./connectorTestRow";
import { timestampMs } from "./latestScope";
import { providerDisplay } from "./providerDisplay";
import { targetCountsText } from "./targetResults";
import type { ConnectorProvider } from "./transport";

/** The most urgent result first. A test without a result that counts ranks above a pass. */
const WORST_FIRST = ["failed", "insufficient_evidence", "not_run", "passed", "not_applicable"] as const satisfies readonly CheckResult[];

export const worstResult = (results: readonly (CheckResult | null)[]) => WORST_FIRST.find((item) => results.includes(item));

/** A failure or a gap that a run recorded stays visible while nobody can say what counts; a pass does not. */
const needsSomeone = (row: ConnectorTestRow) => row.result === "failed" || row.result === "insufficient_evidence";

/** A row while nobody can say what still counts: a pass is held back, and a failure or a gap stays named. */
export const withheldRow = (row: ConnectorTestRow, status: "loading" | "unavailable"): ConnectorTestRow => (
  needsSomeone(row) ? row : { ...row, status, result: null });

type Scope = TestCatalogEntry["scopes"][number];

/** A failure or gap from a run that the catalogue has not read yet: newer than everything it holds. */
const isNews = (result: CheckResult, checkedAt: string | null, scopes: readonly Scope[]) => (
  (result === "failed" || result === "insufficient_evidence") && checkedAt !== null
  && scopes.every((scope) => timestampMs(scope.checkedAt) < timestampMs(checkedAt)));

/**
 * Whether the one result a row shows still counts. A row that names no check is known by its result. A result the
 * catalogue no longer holds, such as that of a repository that left the scope and came back, does not count.
 */
function isStanding(row: ConnectorTestRow, scopes: readonly Scope[]) {
  if (row.result === null) return true;
  const recorded = row.checkId === null ? [] : scopes.filter((scope) => scope.checkId === row.checkId);
  // A failure the catalogue has not read yet is news, whatever older failure of another target it still holds.
  if (row.checkId !== null && recorded.length === 0 && isNews(row.result, row.checkedAt, scopes)) return true;
  const behind = recorded.length > 0 ? recorded : scopes.filter((scope) => scope.result === row.result);
  return behind.length > 0 ? behind.some((scope) => !scope.lapsed) : isNews(row.result, row.checkedAt, scopes);
}

/** Which of the targets a row sums up still count, and whether the catalogue counts others than the row does. */
function standingChecks(row: ConnectorTestRow, checks: NonNullable<ConnectorTestRow["checks"]>, scopes: readonly Scope[]) {
  const byCheck = new Map(scopes.map((scope) => [scope.checkId, scope]));
  // None of them recorded yet: the run is newer than the catalogue, and the next read settles it.
  if (!checks.some(({ checkId }) => byCheck.has(checkId)) && checks.some(({ result }) => isNews(result, row.checkedAt, scopes))) {
    return { standing: checks, isChanged: false };
  }
  const standing = checks.filter(({ checkId }) => {
    const scope = byCheck.get(checkId);
    return scope !== undefined && !scope.lapsed;
  });
  const known = new Set<string | null>(standing.map(({ checkId }) => checkId));
  return {
    standing,
    isChanged: standing.length < checks.length || scopes.some((scope) => !scope.lapsed && !known.has(scope.checkId)),
  };
}

/**
 * A row by what the catalogue still counts of it. Each target's own result says whether it lapsed: the test as a whole
 * says nothing while its source is disconnected, and one target's failure must not keep another's old pass alive. A
 * target the run did not name, such as a repository that is back in scope, can hold the row's result back.
 */
function countedRow(row: ConnectorTestRow, entry: TestCatalogEntry | undefined): ConnectorTestRow {
  if (!entry) return row;
  // Also while the source is disconnected, so that a test does not move into the counted groups.
  const isUncounted = entry.needed === false;
  const judged = isUncounted ? { ...row, isUncounted } : row;
  if (row.result === null) return judged;
  const scopes = row.targetId === undefined ? entry.scopes : entry.scopes.filter((scope) => scope.targetId === row.targetId);
  const summed = row.checks && row.checks.length > 0 ? standingChecks(row, row.checks, scopes) : undefined;
  const own = summed ? worstResult(summed.standing.map((check) => check.result)) ?? null
    : row.result === "not_run" || isStanding(row, scopes) ? row.result : null;
  const counted = scopes.filter((scope) => !scope.lapsed);
  const result = worstResult([own, ...counted.map((scope) => scope.result)]);
  // The old result went and nothing took its place: what the run said of it stays readable.
  if (!result) return { ...judged, result: "not_run", isLapsed: true };
  if (result === row.result && result === own && !summed?.isChanged) {
    // Older runs of the test are recorded, but none of them reads what is connected now.
    return result === "not_run" && row.targetId === undefined && entry.hasPastRuns ? { ...judged, isLapsed: true } : judged;
  }
  const deciding = counted.filter((scope) => scope.result === result);
  if (deciding.length === 0) return { ...judged, result };
  // A target no run has read yet has no day of its own, and the next run settles it.
  const readOnes = deciding.filter((scope) => !isUnreadTarget(scope));
  const days = readOnes.map((scope) => scope.checkedAt).sort();
  return {
    ...judged,
    finding: undefined,
    summary: null,
    coverage: null,
    enteredSettings: undefined,
    result,
    // A list of one target says whose results they are.
    facts: row.targetId !== undefined && row.facts === undefined ? []
      : [
        deciding.length === 1 ? deciding[0]!.targetName : targetCountsText(counted.map((scope) => scope.result)),
        readOnes.length === 0 ? translate("tests.notReadYet") : null,
      ],
    coverageReasons: [...new Set(readOnes.flatMap((scope) => scope.coverageReasons))],
    unsetSettings: [...new Set(deciding.flatMap((scope) => scope.unsetSettings ?? []))],
    overlappingSettings: [...new Set(deciding.flatMap((scope) => scope.overlappingSettings ?? []))],
    checkedAt: days.at(-1) ?? null,
    oldestCheckedAt: days.at(0) ?? null,
    checkId: deciding.length === 1 ? deciding[0]!.checkId : null,
  };
}

const CountedRow = createContext<(row: ConnectorTestRow) => ConnectorTestRow>((row) => row);

/** Judges a row outside the page's own groups, such as in one project's list, by the same catalogue. */
export const useCountedRow = () => useContext(CountedRow);

/**
 * A connector's own page builds its rows from the connector's runs. Which of those results count is the test
 * catalogue's to say, so that this page, Tests, Home and the controls give one number. Until it has answered, no row
 * reads as passed, and what failed stays named. A member who may not open Tests would see every row as recorded; every
 * role that opens a connector's page can open Tests today.
 */
export function CountedRows<Row extends ConnectorTestRow>({ rows, disconnected, completeFor, children }: {
  rows: readonly Row[];
  disconnected: boolean;
  /** Adds this connector's tests that the page has no row for, as Tests counts them, so none of them fails unseen. */
  completeFor?: ConnectorProvider;
  children: (rows: readonly ConnectorTestRow[]) => ReactNode;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { access } = useWorkspaceRoute();
  const queryClient = useQueryClient();
  const isReadable = access !== undefined && !lacksViewCapability(access, "tests");
  const queryKey = access ? testCatalogKey(access) : ["test-catalog"];
  const catalog = useQuery({
    queryKey,
    queryFn: ({ signal }) => readCatalog(access!, withRequestTimeout(signal)),
    enabled: isReadable && rows.length > 0,
    retry: false,
  });
  // A finished run changes what counts. After a disconnect or a reconnect the last answer is about another connection:
  // it is dropped, so that no pass comes back from it, here or on the next visit, before the next answer is here.
  const newest = rows.map((row) => row.checkedAt).filter((date) => date !== null).sort().at(-1);
  const readState = useRef({ disconnected, newest });
  const { refetch } = catalog;
  useLayoutEffect(() => {
    const before = readState.current;
    readState.current = { disconnected, newest };
    if (!isReadable || !access) return;
    if (before.disconnected !== disconnected) void queryClient.resetQueries({ queryKey: testCatalogKey(access), exact: true });
    else if (before.newest !== newest) void refetch();
  }, [access, disconnected, isReadable, newest, queryClient, refetch]);
  // An answer from before the page opened may be from before the disconnect.
  const isOutdated = disconnected && catalog.isError;

  const provide = (judge: (row: ConnectorTestRow) => ConnectorTestRow, unread: readonly ConnectorTestRow[] = []) => (
    <CountedRow.Provider value={judge}>{children([...rows.map(judge), ...unread])}</CountedRow.Provider>
  );
  if (!isReadable || rows.length === 0) return children(rows);
  // A page that reads the same catalogue itself says in its own notice that the read failed.
  const isOnlyReader = queryClient.getQueryCache().find({ queryKey, exact: true })?.getObserversCount() === 1;
  const status = catalog.isError && !catalog.isFetching ? "unavailable" : "loading";
  // Where the catalogue brings the other tests, a failure kept until then is no share of all of them.
  const kept = completeFor && !catalog.data ? { status, isPartOfList: true } as const : {};
  const withhold = (row: ConnectorTestRow): ConnectorTestRow => ({ ...withheldRow(row, status), ...kept });
  if (!catalog.data) {
    return (
      <>
        {status === "unavailable" && isOnlyReader && (
          <PageFailure kind="load" title={t("providers.github.couldNotLoadTheTestResults")} onRetry={() => void refetch()} />
        )}
        {provide(withhold)}
      </>
    );
  }
  const entries = new Map(catalog.data.entries.map((entry) => [entry.ruleId, entry]));
  const read = new Set(rows.map((row) => row.ruleId));
  const unread = completeFor ? catalog.data.entries.filter((entry) => entry.provider === completeFor && !read.has(entry.ruleId)) : [];
  return (
    <>
      {catalog.isError && isOnlyReader && (
        <PageFailure
          kind="refresh"
          title={t("providers.github.couldNotLoadTheTestResults")}
          loadedAt={new Date(catalog.dataUpdatedAt).toISOString()}
          isRetrying={catalog.isFetching}
          onRetry={() => void refetch()}
        />
      )}
      {provide(
        (row) => {
          const judged = countedRow(row, entries.get(row.ruleId));
          return isOutdated ? withhold(judged) : judged;
        },
        unread
          .map((entry) => catalogueRow(entry, providerDisplay[entry.provider].label))
          .map((row) => (isOutdated ? withhold(row) : row)),
      )}
    </>
  );
}

/** One result outside the page's groups, such as a region's own status, in the words of the rows above it. */
export function CountedResult({ row }: { row: ConnectorTestRow }) {
  const { t } = useTranslation(["evidence-connectors", "security-operations"]);
  if (row.status === "unavailable") return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
  if (row.status === "loading" || row.result === null) return null;
  if (row.isUncounted) {
    const label = row.isLapsed ? t("tests.noCurrentResult", { ns: "security-operations" }) : CHECK_RESULT_FORMS[row.result].label;
    return <Text color="secondary">{`${label} · ${t("tests.notCounted", { ns: "security-operations" })}`}</Text>;
  }
  if (row.isLapsed) return <Text color="secondary">{t("tests.noCurrentResult", { ns: "security-operations" })}</Text>;
  return <CheckResultBadge result={row.result} />;
}
