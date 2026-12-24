import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { loadSharedChecks } from "./sharedChecks";

/** The checks a reviewer's open audit engagements share with them. */
export function useSharedChecks(access: WorkspaceAccess | undefined, enabled = true) {
  const queryKey = useMemo(
    () => ["audit-engagements", ...(access ? sessionScopeKey(access) : []), "reviewer-shared-checks"] as const,
    [access],
  );
  const query = useQuery({
    queryKey,
    enabled: enabled && access !== undefined,
    queryFn: ({ signal }) => {
      if (!access) throw new Error("Shared checks need a signed-in reviewer.");
      return loadSharedChecks(access, signal);
    },
  });
  return { queryKey, query };
}
