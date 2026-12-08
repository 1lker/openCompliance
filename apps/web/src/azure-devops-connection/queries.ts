import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { readRule } from "../test-catalog/transport";
import { EMERGENCY_RULE_ID } from "./model";
import { loadAzureDevOpsConnection, type AzureDevopsConnectionView } from "./transport";

/** Query keys of the Azure DevOps connection and its emergency-change rule settings. */
export const azureDevOpsKeys = {
  connection: (access: WorkspaceAccess) => ["azure-devops-connection", ...sessionScopeKey(access)] as const,
  emergencyRule: (access: WorkspaceAccess) => ["azure-devops-emergency-rule", ...sessionScopeKey(access)] as const,
};

/** While a collection run holds the lease, re-read until it finishes so results appear automatically. */
export function azureDevOpsRefetchInterval(view: AzureDevopsConnectionView | undefined): number | false {
  return view?.connection?.running ? REVALIDATE_INTERVAL_MS : false;
}

export function azureDevOpsConnectionQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: azureDevOpsKeys.connection(access),
    queryFn: ({ signal }) => loadAzureDevOpsConnection(access, signal),
    enabled,
    refetchInterval: (query) => azureDevOpsRefetchInterval(query.state.data),
  });
}

export function azureDevOpsEmergencyRuleQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: azureDevOpsKeys.emergencyRule(access),
    queryFn: ({ signal }) => readRule(access, EMERGENCY_RULE_ID, null, signal),
    enabled,
    retry: false,
  });
}
