import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { readCatalog, readRule } from "../test-catalog/transport";
import { loadGitlabConnection } from "./transport";

/** Query keys of the GitLab connection page, all scoped to the signed-in session. */
export const gitlabConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["gitlab-connection", ...sessionScopeKey(access)] as const,
  catalog: (access: WorkspaceAccess) => ["gitlab-test-catalog", ...sessionScopeKey(access)] as const,
  rule: (access: WorkspaceAccess, ruleId: string) => ["gitlab-test-rule", ...sessionScopeKey(access), ruleId] as const,
};

/** Status, discovered projects, latest run, and health of the workspace's GitLab connection. */
export function gitlabConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: gitlabConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadGitlabConnection(access, signal),
  });
}

/** Workspace test catalog entries for GitLab tests (enabled only when configured and the viewer may read tests). */
export function gitlabCatalogQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: gitlabConnectionKeys.catalog(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}

/** Individual GitLab test rule detail, carrying live operator settings (`emergency_label`, `retrospective_approval_days`, `required_approvals`). */
export function gitlabRuleQuery(access: WorkspaceAccess, ruleId: string, enabled: boolean) {
  return queryOptions({
    queryKey: gitlabConnectionKeys.rule(access, ruleId),
    queryFn: ({ signal }) => readRule(access, ruleId, null, signal),
    enabled,
    retry: false,
  });
}
