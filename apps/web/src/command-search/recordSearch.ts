import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import type { RecordCommand } from "../ui/CommandMenu";
import { isRoleRestricted } from "../workspace-session/selectors";
import { groupRecent, useRecentKey } from "./recent";

/**
 * Record search for the command menu: asks each register the member may open for records matching the
 * typed words, through the same list endpoints and `q` / `search` parameters the registers' own search boxes use, and
 * lists a few of each kind under its register's name. A kind that fails or is refused is left out; the pages and
 * commands still show. Answers are cached per session scope for half a minute, so retyping a word does not ask again.
 */
export function useRecordSearch(access: WorkspaceAccess | undefined) {
  const queryClient = useQueryClient();
  const recentKey = useRecentKey(access);
  return useCallback(async (query: string, signal: AbortSignal): Promise<RecordCommand[]> => {
    if (!access || !recentKey) return [];
    const { recordKinds } = await import("./recordKinds");
    const allowed = recordKinds.filter((kind) => !isRoleRestricted(access, kind.view));
    const settled = await Promise.allSettled(allowed.map((kind) => queryClient.fetchQuery({
      queryKey: ["command-search", sessionScopeKey(access), kind.view, query.toLowerCase()],
      queryFn: ({ signal: scopeSignal }) => kind.find(access, query, withRequestTimeout(AbortSignal.any([scopeSignal, signal]))),
      staleTime: STALE_TIME.short,
      retry: false,
    })));
    const records = settled.flatMap((result) => (result.status === "fulfilled" ? result.value : []));
    return groupRecent(recentKey, records);
  }, [access, queryClient, recentKey]);
}
