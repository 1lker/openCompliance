import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadSupabaseConnection } from "./transport";

/** Query keys of the Supabase connection, all scoped to the signed-in session. */
export const supabaseConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["supabase-connection", ...sessionScopeKey(access)] as const,
};

/** The Supabase connection, read again while a run holds the lease so its result appears when it ends. */
export function supabaseConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: supabaseConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadSupabaseConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
