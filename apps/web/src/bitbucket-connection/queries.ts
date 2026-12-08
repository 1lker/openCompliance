import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { readRule } from "../test-catalog/transport";
import { EMERGENCY_RULE_ID, loadBitbucketConnection } from "./transport";

/** Query keys of the Bitbucket Cloud connection, all scoped to the signed-in session. */
export const bitbucketConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["bitbucket-connection", ...sessionScopeKey(access)] as const,
  emergencyRule: (access: WorkspaceAccess) => ["bitbucket-emergency-rule", ...sessionScopeKey(access)] as const,
};

/** The Bitbucket Cloud connection state, repositories, approvals, manual evidence, and latest run. */
export function bitbucketConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: bitbucketConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadBitbucketConnection(access, signal),
  });
}

/**
 * The merged-PR rule detail that holds Bitbucket's emergency-change settings
 * (`emergency_title_marker` and `retrospective_approval_window_days`).
 */
export function bitbucketEmergencyRuleQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: bitbucketConnectionKeys.emergencyRule(access),
    queryFn: ({ signal }) => readRule(access, EMERGENCY_RULE_ID, null, signal),
    enabled,
    retry: false,
  });
}
