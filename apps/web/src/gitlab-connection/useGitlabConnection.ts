import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { notifyInventoryChanged } from "../connectors/transport";
import { changeSetting, type SettingChange, type TestSetting } from "../test-catalog/settings";
import type { TestRuleDetail } from "../test-catalog/transport";
import { meets, reachesSection, viewRequirements } from "../workspace-session/capabilities";
import { gitlabCatalogQuery, gitlabConnectionKeys, gitlabConnectionQuery, gitlabRuleQuery } from "./queries";
import {
  APPROVAL_RULE_ID,
  MERGED_MR_RULE_ID,
  configureGitlabSchedule,
  connectGitlab,
  decideGitlabProject,
  disconnectGitlab,
  recordGitlabRetrospectiveApproval,
  runGitlabCollection,
  type GitlabConnectRequest,
  type GitlabConnectionStatus,
  type GitlabDecideProjectRequest,
  type GitlabProjectDecisionResponse,
  type GitlabRetrospectiveApprovalReceipt,
  type GitlabRetrospectiveApprovalRequest,
  type GitlabRunRequest,
} from "./transport";

const ADMINISTER_REQUIRES = "workspace_administration:workspace";
const READ_TESTS_REQUIRES = viewRequirements.tests?.requires ?? "contribution:own_controls | test_settings:workspace | reviewer";
const REACH_ORDER = ["assigned_work", "own_controls", "workspace"] as const;

type Grant = NonNullable<WorkspaceAccess["capabilities"]>[number];
type Reach = Grant["reach"];

function maxReach(a: Reach, b: Reach): Reach {
  return REACH_ORDER.indexOf(a) >= REACH_ORDER.indexOf(b) ? a : b;
}

function minReach(a: Reach, b: Reach): Reach {
  return REACH_ORDER.indexOf(a) <= REACH_ORDER.indexOf(b) ? a : b;
}

function narrowCapabilities(
  sessionCaps: readonly Grant[] | undefined,
  statusCaps: readonly Grant[] | undefined,
): Grant[] | undefined {
  if (statusCaps === undefined) return sessionCaps ? [...sessionCaps] : undefined;
  if (sessionCaps === undefined) return [...statusCaps];
  const statusByCapability = new Map<Grant["capability"], Reach>();
  for (const grant of statusCaps) {
    const existing = statusByCapability.get(grant.capability);
    statusByCapability.set(grant.capability, existing ? maxReach(existing, grant.reach) : grant.reach);
  }
  const narrowed: Grant[] = [];
  for (const grant of sessionCaps) {
    const statusReach = statusByCapability.get(grant.capability);
    if (statusReach !== undefined) {
      narrowed.push({ capability: grant.capability, reach: minReach(grant.reach, statusReach) });
    }
  }
  return narrowed;
}

export type SessionRetrospectiveApproval = {
  key: string;
  projectId: number;
  projectPath: string;
  mergeRequestIid: number;
  receipt: GitlabRetrospectiveApprovalReceipt;
};

export type GitlabSettingEntry = {
  ruleId: string;
  setting: TestSetting;
};

/**
 * Owns all GitLab connection queries, mutations, role/capability gates, and cache updates.
 * Session-scoped queries prevent cross-workspace leakage; 401/403 responses flow to the
 * shared query client session scope.
 */
export function useGitlabConnection(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const [recordedApprovals, setRecordedApprovals] = useState<SessionRetrospectiveApproval[]>([]);

  const connectionQuery = useQuery(gitlabConnectionQuery(access));
  const status = connectionQuery.data ?? null;
  const statusAccess = status?.access ?? access;

  // Require both session `access` and server-returned `status.access` (when present) to grant
  // each capability, and narrow `effectiveAccess` to their intersection.
  const effectiveAccess: WorkspaceAccess = useMemo(() => {
    const capabilities = narrowCapabilities(access.capabilities, status?.access.capabilities);
    return capabilities !== undefined ? { ...access, capabilities } : access;
  }, [access, status?.access.capabilities]);

  const canAdminister = useMemo(
    () => meets(access, ADMINISTER_REQUIRES) && meets(statusAccess, ADMINISTER_REQUIRES),
    [access, statusAccess],
  );
  const canReadTests = useMemo(
    () => meets(access, READ_TESTS_REQUIRES) && meets(statusAccess, READ_TESTS_REQUIRES),
    [access, statusAccess],
  );
  const canChangeTestSettings = useMemo(
    () => reachesSection(access, "changeTestSettings") && reachesSection(statusAccess, "changeTestSettings"),
    [access, statusAccess],
  );

  const configured = status?.configured === true;
  const readTestsEnabled = configured && canReadTests;

  const catalogQuery = useQuery(gitlabCatalogQuery(access, readTestsEnabled));
  const mergedMrRuleQuery = useQuery(gitlabRuleQuery(access, MERGED_MR_RULE_ID, readTestsEnabled));
  const approvalRuleQuery = useQuery(gitlabRuleQuery(access, APPROVAL_RULE_ID, readTestsEnabled));

  const setStatus = useCallback(
    (next: GitlabConnectionStatus) => {
      queryClient.setQueryData(gitlabConnectionKeys.connection(access), next);
    },
    [access, queryClient],
  );

  const invalidateCatalog = useCallback(() => {
    if (!canReadTests) return;
    void queryClient.invalidateQueries({ queryKey: gitlabConnectionKeys.catalog(access), exact: true });
  }, [access, canReadTests, queryClient]);

  const refreshConnection = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: gitlabConnectionKeys.connection(access), exact: true });
    invalidateCatalog();
  }, [access, invalidateCatalog, queryClient]);

  const retryRules = useCallback(() => {
    if (mergedMrRuleQuery.isError) void mergedMrRuleQuery.refetch();
    if (approvalRuleQuery.isError) void approvalRuleQuery.refetch();
  }, [approvalRuleQuery, mergedMrRuleQuery]);

  const retryFailedReads = useCallback(() => {
    if (connectionQuery.isError) void connectionQuery.refetch();
    if (catalogQuery.isError) void catalogQuery.refetch();
    if (mergedMrRuleQuery.isError) void mergedMrRuleQuery.refetch();
    if (approvalRuleQuery.isError) void approvalRuleQuery.refetch();
  }, [approvalRuleQuery, catalogQuery, connectionQuery, mergedMrRuleQuery]);

  const connectMutation = useMutation({
    mutationFn: (request: GitlabConnectRequest) => connectGitlab(access, request),
    onSuccess: (next) => {
      setStatus(next);
      invalidateCatalog();
      notifyInventoryChanged(access);
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: () => disconnectGitlab(access),
    onSuccess: (next) => {
      setStatus(next);
      setRecordedApprovals([]);
      invalidateCatalog();
      notifyInventoryChanged(access);
    },
  });

  const runMutation = useMutation({
    mutationFn: (request: GitlabRunRequest = {}) => runGitlabCollection(access, request),
    onSuccess: (summary) => {
      queryClient.setQueryData<GitlabConnectionStatus>(
        gitlabConnectionKeys.connection(access),
        (previous) => (previous ? { ...previous, latestRun: summary } : previous),
      );
      void queryClient.invalidateQueries({ queryKey: gitlabConnectionKeys.connection(access), exact: true });
      invalidateCatalog();
    },
  });

  const scheduleMutation = useMutation({
    mutationFn: (request: {
      intervalHours: number | null;
      enabled: boolean;
      tokenExpiryWarningDays?: number | null;
    }) => configureGitlabSchedule(access, request),
    onSuccess: (next) => {
      setStatus(next);
      invalidateCatalog();
    },
  });

  const decideProjectMutation = useMutation({
    mutationFn: ({ projectId, request }: { projectId: number; request: GitlabDecideProjectRequest }) =>
      decideGitlabProject(access, projectId, request),
    onSuccess: (response: GitlabProjectDecisionResponse) => {
      queryClient.setQueryData<GitlabConnectionStatus>(
        gitlabConnectionKeys.connection(access),
        (previous) => {
          if (!previous) return previous;
          const exists = previous.projects.some((item) => item.projectId === response.project.projectId);
          const projects = exists
            ? previous.projects.map((item) => (item.projectId === response.project.projectId ? response.project : item))
            : [...previous.projects, response.project];
          return { ...previous, projects };
        },
      );
      void queryClient.invalidateQueries({ queryKey: gitlabConnectionKeys.connection(access), exact: true });
    },
  });

  const retroApprovalMutation = useMutation({
    mutationFn: ({
      request,
    }: {
      request: GitlabRetrospectiveApprovalRequest;
      projectPath: string;
    }) => recordGitlabRetrospectiveApproval(access, request),
    onSuccess: (receipt, { request, projectPath }) => {
      const key = `${request.projectId}:${request.mergeRequestIid}`;
      setRecordedApprovals((previous) => {
        const entry: SessionRetrospectiveApproval = {
          key,
          projectId: request.projectId,
          projectPath,
          mergeRequestIid: request.mergeRequestIid,
          receipt,
        };
        return [entry, ...previous.filter((item) => item.key !== key)];
      });
      void queryClient.invalidateQueries({ queryKey: gitlabConnectionKeys.connection(access), exact: true });
    },
  });

  const changeSettingMutation = useMutation({
    mutationFn: ({ ruleId, key, change }: { ruleId: string; key: string; change: SettingChange }) =>
      changeSetting(access, ruleId, key, change),
    onSuccess: (nextSettings, { ruleId }) => {
      queryClient.setQueryData<TestRuleDetail>(
        gitlabConnectionKeys.rule(access, ruleId),
        (previous) => (previous ? { ...previous, settings: nextSettings } : previous),
      );
      invalidateCatalog();
    },
  });

  const ruleSettings = useMemo<GitlabSettingEntry[]>(() => {
    const entries: GitlabSettingEntry[] = [];
    for (const setting of mergedMrRuleQuery.data?.settings ?? []) {
      entries.push({ ruleId: MERGED_MR_RULE_ID, setting });
    }
    for (const setting of approvalRuleQuery.data?.settings ?? []) {
      entries.push({ ruleId: APPROVAL_RULE_ID, setting });
    }
    return entries;
  }, [approvalRuleQuery.data?.settings, mergedMrRuleQuery.data?.settings]);

  const anyMutating =
    connectMutation.isPending
    || disconnectMutation.isPending
    || runMutation.isPending
    || scheduleMutation.isPending
    || decideProjectMutation.isPending
    || retroApprovalMutation.isPending
    || changeSettingMutation.isPending;

  return {
    effectiveAccess,
    canAdminister,
    canReadTests,
    canChangeTestSettings,
    status,
    connectionQuery,
    catalogQuery,
    mergedMrRuleQuery,
    approvalRuleQuery,
    ruleSettings,
    recordedApprovals,
    anyMutating,
    connectMutation,
    disconnectMutation,
    runMutation,
    scheduleMutation,
    decideProjectMutation,
    retroApprovalMutation,
    changeSettingMutation,
    refreshConnection,
    retryRules,
    retryFailedReads,
  };
}
