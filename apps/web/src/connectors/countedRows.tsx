import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { withRequestTimeout } from "../shared/timeouts";
import { testEntryLapsed, testEntryNotNeeded } from "../test-catalog/display";
import { testCatalogKey } from "../test-catalog/queries";
import { readCatalog, type TestCatalogEntry } from "../test-catalog/transport";
import { PageFailure } from "../ui/layout";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { ConnectorTestRow } from "./connectorTestRow";

/** What a row's result still says, by the catalogue: a pass lapses with age or a disconnect, a failure never does. */
function countedRow(row: ConnectorTestRow, entry: TestCatalogEntry | undefined): ConnectorTestRow {
  if (!entry) return row;
  const isUncounted = testEntryNotNeeded(entry);
  const recorded = row.checkId ? entry.scopes.find((scope) => scope.checkId === row.checkId) : undefined;
  // A row over several targets names no check, and its newest result is as old as the catalogue's own.
  const isLapsed = recorded ? recorded.lapsed : row.checkId === null && testEntryLapsed(entry);
  if (!isLapsed || (row.result !== "passed" && row.result !== "not_applicable")) return isUncounted ? { ...row, isUncounted } : row;
  return { ...row, isUncounted, result: "not_run", isLapsed, coverage: null, coverageReasons: [], summary: null };
}

/**
 * A connector's own page builds its rows from the connector's runs. Which of those results count is the test
 * catalogue's to say, so that this page, Tests, Home and the controls give one number. Until it has answered, no row
 * reads as passed.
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

  if (!isReadable || rows.length === 0) return children(rows);
  if (!catalog.data) {
    const status = catalog.isError && !catalog.isFetching ? "unavailable" : "loading";
    // A page that reads the same catalogue itself says in its own notice that the read failed.
    const isOnlyReader = queryClient.getQueryCache().find({ queryKey, exact: true })?.getObserversCount() === 1;
    return (
      <>
        {status === "unavailable" && isOnlyReader && (
          <PageFailure kind="load" title={t("providers.github.couldNotLoadTheTestResults")} onRetry={() => void refetch()} />
        )}
        {children(rows.map((row) => ({ ...row, status, result: null })))}
      </>
    );
  }
  const entries = new Map(catalog.data.entries.map((entry) => [entry.ruleId, entry]));
  return children(rows.map((row) => countedRow(row, entries.get(row.ruleId))));
}
