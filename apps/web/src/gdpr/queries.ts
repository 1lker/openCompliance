import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { readGdprReadiness, type GdprFramework } from "./transport";

/** Query keys for the GDPR overview, scoped to the signed-in session. */
export const gdprKeys = {
  all: (access: WorkspaceAccess) => ["gdpr", ...sessionScopeKey(access)] as const,
  readiness: (access: WorkspaceAccess, framework: GdprFramework) =>
    [...gdprKeys.all(access), "readiness", framework] as const,
};

export function gdprReadinessQuery(access: WorkspaceAccess, framework: GdprFramework) {
  return queryOptions({
    queryKey: gdprKeys.readiness(access, framework),
    queryFn: ({ signal }) => readGdprReadiness(access, framework, signal),
  });
}
