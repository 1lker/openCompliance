import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { readAgainAfterKeyDeleted } from "../connectors/connectorSettings";
import { testCatalogKey } from "../test-catalog/queries";
import { changeSetting, type SettingChange, type TestSetting } from "../test-catalog/settings";
import type { TestRuleDetail } from "../test-catalog/transport";
import {
  canAdministerAzureDevOps,
  canChangeEmergencySettings,
  canReadAzureDevOpsTests,
  EMERGENCY_RULE_ID,
} from "./model";
import {
  azureDevOpsConnectionQuery,
  azureDevOpsEmergencyRuleQuery,
  azureDevOpsKeys,
} from "./queries";
import {
  configureAzureDevOpsSchedule,
  connectAzureDevOps,
  decideAzureDevOpsRepository,
  disconnectAzureDevOps,
  recordAzureDevOpsRetrospectiveApproval,
  runAzureDevOpsNow,
  type AzureDevopsConnectionView,
  type AzureDevopsConnectRequest,
  type AzureDevopsRepositoryDecisionRequest,
  type AzureDevopsRetrospectiveApprovalRequest,
  type AzureDevopsScheduleRequest,
} from "./transport";

export function useAzureDevOpsConnection(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const sessionCanAdminister = canAdministerAzureDevOps(access);

  const connectionQuery = useQuery(azureDevOpsConnectionQuery(access, sessionCanAdminister));
  const effectiveAccess = connectionQuery.data?.access ?? access;

  const canAdminister = sessionCanAdminister && canAdministerAzureDevOps(effectiveAccess);
  const canReadTests = canReadAzureDevOpsTests(access) && canReadAzureDevOpsTests(effectiveAccess);
  const canChangeSettings = canChangeEmergencySettings(access) && canChangeEmergencySettings(effectiveAccess);

  const shouldReadEmergencyRule =
    canAdminister
    && canReadTests
    && connectionQuery.data?.configured === true
    && connectionQuery.data.connection !== null;

  const emergencyRuleQuery = useQuery(
    azureDevOpsEmergencyRuleQuery(access, shouldReadEmergencyRule),
  );

  const setConnection = useCallback(
    (view: AzureDevopsConnectionView) => {
      queryClient.setQueryData(azureDevOpsKeys.connection(access), view);
    },
    [access, queryClient],
  );

  const refreshConnection = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: azureDevOpsKeys.connection(access), exact: true }),
    [access, queryClient],
  );

  const refreshEmergencyRule = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: azureDevOpsKeys.emergencyRule(access), exact: true }),
    [access, queryClient],
  );

  const setEmergencySettings = useCallback(
    (settings: TestSetting[]) => {
      queryClient.setQueryData<TestRuleDetail | undefined>(
        azureDevOpsKeys.emergencyRule(access),
        (current) => (current ? { ...current, settings } : current),
      );
    },
    [access, queryClient],
  );

  const connectMutation = useMutation({
    mutationFn: (request: AzureDevopsConnectRequest) => connectAzureDevOps(access, request),
    onSuccess: (view) => {
      setConnection(view);
      refreshEmergencyRule();
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: () => disconnectAzureDevOps(access),
    onSuccess: (view) => {
      setConnection(view);
      readAgainAfterKeyDeleted(queryClient, access, "azure_devops");
    },
  });

  const runNowMutation = useMutation({
    mutationFn: () => runAzureDevOpsNow(access),
    onSuccess: setConnection,
  });

  const scheduleMutation = useMutation({
    mutationFn: (request: AzureDevopsScheduleRequest) => configureAzureDevOpsSchedule(access, request),
    onSuccess: setConnection,
  });

  const repositoryDecisionMutation = useMutation({
    mutationFn: ({ repositoryId, request }: {
      repositoryId: string;
      request: AzureDevopsRepositoryDecisionRequest;
    }) => decideAzureDevOpsRepository(access, repositoryId, request),
    onSuccess: (updatedRepo) => {
      queryClient.setQueryData<AzureDevopsConnectionView | undefined>(
        azureDevOpsKeys.connection(access),
        (current) => {
          if (!current) return current;
          return {
            ...current,
            repositories: current.repositories.map((repo) =>
              repo.repositoryId === updatedRepo.repositoryId ? updatedRepo : repo,
            ),
          };
        },
      );
      refreshConnection();
      // Taking a repository out of scope, or back in, changes which results count.
      void queryClient.invalidateQueries({ queryKey: testCatalogKey(access), exact: true });
    },
  });

  const retrospectiveApprovalMutation = useMutation({
    mutationFn: (request: AzureDevopsRetrospectiveApprovalRequest) =>
      recordAzureDevOpsRetrospectiveApproval(access, request),
    onSuccess: () => {
      refreshConnection();
    },
  });

  const emergencySettingMutation = useMutation({
    mutationFn: ({ key, change }: { key: string; change: SettingChange }) =>
      changeSetting(access, EMERGENCY_RULE_ID, key, change),
    onSuccess: setEmergencySettings,
  });

  return {
    canAdminister,
    canReadTests,
    canChangeSettings,
    connectionQuery,
    emergencyRuleQuery,
    refreshConnection,
    refreshEmergencyRule,
    connectMutation,
    disconnectMutation,
    runNowMutation,
    scheduleMutation,
    repositoryDecisionMutation,
    retrospectiveApprovalMutation,
    emergencySettingMutation,
  };
}
