import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import {
  buildVulnerabilityListQuery,
  getVulnerability,
  getVulnerabilityPolicy,
  listAvailableScopeEntries,
  listVulnerabilities,
} from "./transport";
import type { VulnerabilityListFilters } from "./types";

/** Query keys of the vulnerabilities register, every one scoped to the signed-in session. */
export const vulnerabilityKeys = {
  all: (access: WorkspaceAccess) => ["vulnerabilities", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...vulnerabilityKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, filters: VulnerabilityListFilters, before: string | null) =>
    [...vulnerabilityKeys.lists(access), buildVulnerabilityListQuery(filters, before).toString()] as const,
  details: (access: WorkspaceAccess) => [...vulnerabilityKeys.all(access), "detail"] as const,
  detail: (access: WorkspaceAccess, id: string) => [...vulnerabilityKeys.details(access), id] as const,
  policy: (access: WorkspaceAccess) => [...vulnerabilityKeys.all(access), "policy"] as const,
  scopeOptions: (access: WorkspaceAccess) => [...vulnerabilityKeys.all(access), "scope-options"] as const,
};

export function vulnerabilityListQuery(
  access: WorkspaceAccess,
  filters: VulnerabilityListFilters,
  before: string | null,
) {
  return {
    queryKey: vulnerabilityKeys.list(access, filters, before),
    queryFn: ({ signal }: { signal: AbortSignal }) => listVulnerabilities(access, filters, before, signal),
  };
}

export function vulnerabilityDetailQuery(access: WorkspaceAccess, id: string) {
  return {
    queryKey: vulnerabilityKeys.detail(access, id),
    queryFn: ({ signal }: { signal: AbortSignal }) => getVulnerability(access, id, signal),
  };
}

export function vulnerabilityPolicyQuery(access: WorkspaceAccess) {
  return {
    queryKey: vulnerabilityKeys.policy(access),
    queryFn: ({ signal }: { signal: AbortSignal }) => getVulnerabilityPolicy(access, signal),
  };
}

export function vulnerabilityScopeOptionsQuery(access: WorkspaceAccess) {
  return {
    queryKey: vulnerabilityKeys.scopeOptions(access),
    queryFn: ({ signal }: { signal: AbortSignal }) => listAvailableScopeEntries(access, signal),
  };
}
