import { useQuery } from "@tanstack/react-query";
import { useLayoutEffect } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { connectorCoverageKeys } from "./queries";
import { readConnectorCoverage } from "./transport";

/**
 * The connector coverage held in the query cache. A failed refetch keeps the coverage already
 * shown; a failure that puts the session out of scope withdraws it and goes to `onAccessFailure`.
 */
export function useConnectorCoverage(access: WorkspaceAccess, onAccessFailure: (failure: unknown) => void, enabled = true) {
  const query = useQuery({
    enabled,
    queryKey: connectorCoverageKeys.view(access),
    queryFn: ({ signal }) => readConnectorCoverage(access, signal),
  });
  const failure = enabled ? query.error : null;
  const outOfScope = failure !== null && isScopeFailure(failure);
  useLayoutEffect(() => {
    if (outOfScope) onAccessFailure(failure);
  }, [failure, onAccessFailure, outOfScope]);
  return {
    coverage: outOfScope ? undefined : query.data,
    loadedAt: !outOfScope && query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : undefined,
    status: outOfScope ? "unavailable" as const : query.isError ? "error" as const : query.data ? "ready" as const : "loading" as const,
    reload: () => void query.refetch(),
  };
}
