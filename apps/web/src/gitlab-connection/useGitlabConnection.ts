import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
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

  // Merge capabilities from session and status payload so role gating never loosens if either restricts them.
  const effectiveAccess: WorkspaceAccess = useMemo(() => {
    const capabilities = access.capabilities ?? status?.access.capabilities;
    return capabilities !== undefined ? { ...access, capabilities } : access;
  }, [access, status?.access.capabilities]);

  const canAdminister = meets(effectiveAccess, ADMINISTER_REQUIRES);
  const canReadTests = meets(effectiveAccess, READ_TESTS_REQUIRES);
  const canChangeTestSettings = reachesSection(effectiveAccess, "changeTestSettings");

  const configured = status?.configured === true;
  const readTestsEnabled = configured && canReadTests;

  const catalogQuery = useQuery(gitlabCatalogQuery(effectiveAccess, readTestsEnabled));
  const mergedMrRuleQuery = useQuery(gitlabRuleQuery(effectiveAccess, MERGED_MR_RULE_ID, readTestsEnabled));
  const approvalRuleQuery = useQuery(gitlabRuleQuery(effectiveAccess, APPROVAL_RULE_ID, readTestsEnabled));

  const setStatus = useCallback(
    (next: GitlabConnectionStatus) => {
      queryClient.setQueryData(gitlabConnectionKeys.connection(access), next);
    },
    [access, queryClient],
  );

  const invalidateCatalog = useCallback(() => {
    if (!canReadTests) return;
    void queryClient.invalidateQueries({ queryKey: gitlabConnectionKeys.catalog(effectiveAccess), exact: true });
  }, [canReadTests, effectiveAccess, queryClient]);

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
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: () => disconnectGitlab(access),
    onSuccess: (next) => {
      setStatus(next);
      setRecordedApprovals([]);
      invalidateCatalog();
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
      changeSetting(effectiveAccess, ruleId, key, change),
    onSuccess: (nextSettings, { ruleId }) => {
      queryClient.setQueryData<TestRuleDetail>(
        gitlabConnectionKeys.rule(effectiveAccess, ruleId),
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
