import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { readStarterRisks } from "./transport";
import { STALE_TIME } from "../shared/queryTiming";

/** Query keys of the starter risks, scoped to the signed-in session. */
export const starterRiskKeys = {
  library: (access: WorkspaceAccess, language: string) => ["starter-risks", ...sessionScopeKey(access), "library", language] as const,
};

/** The starter risk library with each entry's state in this workspace. */
export function starterRisksQuery(access: WorkspaceAccess, language: string) {
  return queryOptions({
    queryKey: starterRiskKeys.library(access, language),
    queryFn: ({ signal }) => readStarterRisks(access, language, withRequestTimeout(signal)),
    staleTime: STALE_TIME.short,
  });
}
