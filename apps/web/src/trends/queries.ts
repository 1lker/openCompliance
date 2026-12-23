import { keepPreviousData, queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { STALE_TIME } from "../shared/queryTiming";
import { EXPORT_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { readTrends, type TrendsPeriod } from "./transport";

export const trendsKeys = {
  all: (access: WorkspaceAccess) => ["trends", ...sessionScopeKey(access)] as const,
  period: (access: WorkspaceAccess, { from, to }: TrendsPeriod) =>
    [...trendsKeys.all(access), from ?? null, to ?? null] as const,
};

export function trendsQuery(access: WorkspaceAccess, period: TrendsPeriod) {
  return queryOptions({
    queryKey: trendsKeys.period(access, period),
    // The report judges every framework at the end of every step, so it may take as long as an export.
    queryFn: ({ signal }) => readTrends(access, period, withRequestTimeout(signal, EXPORT_TIMEOUT_MS)),
    staleTime: STALE_TIME.standard,
    placeholderData: keepPreviousData,
  });
}
