import { useQueries } from "@tanstack/react-query";
import { createContext, useContext, type ReactNode } from "react";
import { loadCheckPage, type CheckSummary } from "../api";
import { CheckScopeError } from "../evidence/checkFinding";
import { readsChecks } from "../evidence/FailingFinding";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { StatusColumnScope } from "../ui/layout/CompactRegister";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { connectorText } from "./connectorText";
import type { ConnectorTestRow } from "./ConnectorTestsTable";

type Finding = Pick<CheckSummary, "title" | "finding" | "explanation">;
type Row = Pick<ConnectorTestRow, "checkId" | "result" | "finding" | "status">;
const Findings = createContext<ReadonlyMap<string, Finding> | undefined>(undefined);

/** The check summary endpoint's maximum page size (checks::MAX_PAGE_SIZE). */
const FINDINGS_PAGE_SIZE = 100;

/** Subscriptions and projects share a single read across all their tables. */
export function ConnectorFindingScope({ rows, children }: { rows: readonly Row[]; children: ReactNode }) {
  const findings = useRowFindings(rows);
  return (
    <Findings.Provider value={findings}>
      <StatusColumnScope>{children}</StatusColumnScope>
    </Findings.Provider>
  );
}

/** Keep the query above the register's wide/narrow switch and scope cached labels to this member. */
export function useRowFindings(rows: readonly Row[]) {
  const parent = useContext(Findings);
  const { access } = useWorkspaceRoute();
  const ids = parent ? [] : [...new Set(rows.flatMap((row) =>
    (row.result === "failed" || row.result === "insufficient_evidence") && row.checkId && !row.finding && (!row.status || row.status === "ready")
      ? [row.checkId] : [],
  ))].sort();
  const batches: string[][] = [];
  if (access && readsChecks(access)) {
    for (let start = 0; start < ids.length; start += FINDINGS_PAGE_SIZE) {
      batches.push(ids.slice(start, start + FINDINGS_PAGE_SIZE));
    }
  }
  const pages = useQueries({
    queries: batches.map((findingIds) => ({
      queryKey: ["connector-findings", access && sessionScopeKey(access), findingIds],
      queryFn: async ({ signal }: { signal: AbortSignal }) => {
        const page = await loadCheckPage({ findingIds }, withRequestTimeout(signal));
        if (!access || !page.access || !sameMemberScope(page.access, access)) throw new CheckScopeError();
        return page.checks;
      },
      retry: false,
      staleTime: STALE_TIME.standard,
      meta: { shellBackground: true },
    })),
  });
  if (parent) return parent;
  const findings = new Map<string, Finding>();
  for (const page of pages) {
    if (!page.isSuccess) continue;
    for (const check of page.data) {
      if (check.status === "failed" || check.status === "insufficient_evidence") findings.set(check.id, check);
    }
  }
  return findings;
}

/** What a row's failed check found: the records it names and how many more there are. */
export function findingText(row: Pick<ConnectorTestRow, "checkId" | "finding">, findings: ReadonlyMap<string, Finding>): string | undefined {
  const finding = row.checkId ? findings.get(row.checkId)?.finding : undefined;
  if (!finding || row.finding) return row.finding;
  const { failing, total, itemLabels } = finding;
  const text = connectorText(total == null ? "evidence.finding.rowFailed" : "evidence.finding.row", {
    failing: formatCount(failing),
    total: total == null ? undefined : formatCount(total),
    items: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(itemLabels),
  });
  const remaining = failing - itemLabels.length;
  return remaining > 0 ? `${text} ${connectorText("evidence.finding.more", { amount: formatCount(remaining) })}` : text;
}
