import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { loadEmailDomains } from "./transport";

/** Query keys of the email domains, all scoped to the signed-in session. */
export const emailDomainKeys = {
  all: (access: WorkspaceAccess) => ["email-domains", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...emailDomainKeys.all(access), "list"] as const,
};

/** A failure that means the caller may not read the domains: never retried, the list is withdrawn. */
export function isAccessFailure(failure: unknown) {
  return failure instanceof ControlScopeError || isAuthError(failure);
}

/** The listed domains with their latest results and the schedule, read again while a run is in progress. */
export function emailDomainsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: emailDomainKeys.list(access),
    queryFn: ({ signal }) => loadEmailDomains(access, withRequestTimeout(signal)),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
