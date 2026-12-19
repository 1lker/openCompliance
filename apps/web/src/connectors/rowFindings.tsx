import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, type ReactNode } from "react";
import { loadCheckPage, type CheckSummary } from "../api";
import { CheckScopeError } from "../evidence/checkFinding";
import { readsChecks } from "../evidence/FailingFinding";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import type { ConnectorTestRow } from "./ConnectorTestsTable";

type Finding = NonNullable<CheckSummary["finding"]>;
type Row = Pick<ConnectorTestRow, "checkId" | "result" | "finding" | "status">;
const Findings = createContext<ReadonlyMap<string, Finding> | undefined>(undefined);

/** The check summary endpoint's maximum page size (checks::MAX_PAGE_SIZE). */
const FINDINGS_PAGE_SIZE = 100;

/** Subscriptions and projects share a single read across all their tables. */
export function ConnectorFindingScope({ rows, children }: { rows: readonly Row[]; children: ReactNode }) {
  const findings = useRowFindings(rows);
  return <Findings.Provider value={findings}>{children}</Findings.Provider>;
}

/** Keep the query above the register's wide/narrow switch and scope cached labels to this member. */
export function useRowFindings(rows: readonly Row[]) {
  const parent = useContext(Findings);
  const { access } = useWorkspaceRoute();
  const ids = parent ? [] : [...new Set(rows.flatMap((row) =>
    row.result === "failed" && row.checkId && !row.finding && (!row.status || row.status === "ready")
      ? [row.checkId] : [],
  ))].sort();
  const enabled = !!access && readsChecks(access) && ids.length > 0;
  const query = useQuery({
    queryKey: ["connector-findings", access && sessionScopeKey(access), ids],
    enabled,
    queryFn: async ({ signal }) => {
      const findings = new Map<string, Finding>();
      for (let start = 0; start < ids.length; start += FINDINGS_PAGE_SIZE) {
        const findingIds = ids.slice(start, start + FINDINGS_PAGE_SIZE);
        const page = await loadCheckPage({ findingIds }, withRequestTimeout(signal));
        if (!access || !page.access || !sameMemberScope(page.access, access)) throw new CheckScopeError();
        for (const check of page.checks) {
          if (check.status === "failed" && check.finding) findings.set(check.id, check.finding);
        }
      }
      return findings;
    },
    retry: false,
    staleTime: STALE_TIME.standard,
    meta: { shellBackground: true },
  });
  return parent ?? (enabled && query.isSuccess ? query.data : new Map<string, Finding>());
}
