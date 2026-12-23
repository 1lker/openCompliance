import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useRef, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { withRequestTimeout } from "../shared/timeouts";
import { testCatalogKey } from "../test-catalog/queries";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { PageFailure } from "../ui/layout";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { ConnectorTestRow } from "./connectorTestRow";
import { connectorText } from "./connectorText";

/** The most urgent result first. A test without a result that counts ranks above a pass. */
const WORST_FIRST = ["failed", "insufficient_evidence", "not_run", "passed", "not_applicable"] as const satisfies readonly CheckResult[];

export const worstResult = (results: readonly (CheckResult | null)[]) => WORST_FIRST.find((item) => results.includes(item));

/** A failure or a gap that a run recorded stays visible while nobody can say what counts; a pass does not. */
const needsSomeone = (row: ConnectorTestRow) => row.result === "failed" || row.result === "insufficient_evidence";

/** Whether the result a row shows still counts, by the targets it was read from. */
function isStanding(row: ConnectorTestRow, scopes: TestCatalogEntry["scopes"]) {
  // A row over several targets names no check, and neither does a target that was not read: that is no match.
  const recorded = row.checkId === null ? [] : scopes.filter((scope) => scope.checkId === row.checkId);
  const alike = recorded.length > 0 ? recorded : scopes.filter((scope) => scope.result === row.result);
  const behind = alike.length > 0 ? alike : scopes;
  return behind.length === 0 || behind.some((scope) => !scope.lapsed);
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
  const own = row.result !== "not_run" && !isStanding(row, scopes) ? null : row.result;
  const counted = scopes.filter((scope) => !scope.lapsed);
  const result = worstResult([own, ...counted.map((scope) => scope.result)]);
  if (result === own) return judged;
  // The old result went and nothing took its place: what the run said of it stays readable.
  if (!result) return { ...judged, result: "not_run", isLapsed: true };
  const standing = counted.filter((scope) => scope.result === result);
  return {
    ...judged,
    finding: undefined,
    summary: null,
    coverage: null,
    result,
    facts: [standing.length === 1 ? standing[0]!.targetName : connectorText("providers.common.targets", { v0: standing.length })],
    coverageReasons: [...new Set(standing.flatMap((scope) => scope.coverageReasons))],
    checkedAt: standing.map((scope) => scope.checkedAt).sort().at(-1) ?? null,
    checkId: standing.length === 1 ? standing[0]!.checkId : null,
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
export function CountedRows<Row extends ConnectorTestRow>({ rows, disconnected, children }: {
  rows: readonly Row[];
  disconnected: boolean;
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
  // A finished run, a disconnect and a reconnect change what counts.
  const newest = rows.map((row) => row.checkedAt).filter((date) => date !== null).sort().at(-1);
  const state = `${disconnected} ${newest}`;
  const readState = useRef(state);
  const { refetch } = catalog;
  useEffect(() => {
    if (readState.current === state) return;
    readState.current = state;
    if (isReadable) void refetch();
  }, [isReadable, refetch, state]);

  const provide = (judge: (row: ConnectorTestRow) => ConnectorTestRow) => (
    <CountedRow.Provider value={judge}>{children(rows.map(judge))}</CountedRow.Provider>
  );
  if (!isReadable || rows.length === 0) return children(rows);
  // A page that reads the same catalogue itself says in its own notice that the read failed.
  const isOnlyReader = queryClient.getQueryCache().find({ queryKey, exact: true })?.getObserversCount() === 1;
  if (!catalog.data) {
    const status = catalog.isError && !catalog.isFetching ? "unavailable" : "loading";
    const withhold = (row: ConnectorTestRow): ConnectorTestRow => (needsSomeone(row) ? row : { ...row, status, result: null });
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
      {provide((row) => countedRow(row, entries.get(row.ruleId)))}
    </>
  );
}

/** One result outside the page's groups, such as a region's own status, in the words of the rows above it. */
export function CountedResult({ row }: { row: ConnectorTestRow }) {
  const { t } = useTranslation(["evidence-connectors", "security-operations"]);
  if (row.status === "unavailable") return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
  if (row.status === "loading" || row.result === null) return null;
  if (row.isLapsed) return <Text color="secondary">{t("tests.noCurrentResult", { ns: "security-operations" })}</Text>;
  return <CheckResultBadge result={row.result} />;
}
