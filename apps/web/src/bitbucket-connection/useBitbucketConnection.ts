import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import type { WorkspaceAccess } from "../api";
import { readAgainAfterKeyDeleted } from "../connectors/connectorSettings";
import { ApiError, isAuthError } from "../shared/apiError";
import { testCatalogKey } from "../test-catalog/queries";
import { changeSetting, type SettingChange, type TestSetting } from "../test-catalog/settings";
import type { TestRuleDetail } from "../test-catalog/transport";
import { useActionToast } from "../ui/feedback";
import { meets, sectionRequirements, viewRequirements } from "../workspace-session/capabilities";
import {
  bitbucketConnectionKeys,
  bitbucketConnectionQuery,
  bitbucketEmergencyRuleQuery,
} from "./queries";
import {
  EMERGENCY_RULE_ID,
  EMERGENCY_SETTING_KEYS,
  configureBitbucketSchedule,
  connectBitbucketWorkspace,
  decideBitbucketRepository,
  disconnectBitbucketWorkspace,
  recordBitbucketManualEvidence,
  recordBitbucketRetrospectiveApproval,
  runBitbucketCollection,
  runErrorMessage,
  scheduleErrorMessage,
  type BitbucketConnectRequest,
  type BitbucketConnectionView,
  type BitbucketDecideRepositoryRequest,
  type BitbucketManualEvidenceRequest,
  type BitbucketRetrospectiveApprovalRequest,
  type BitbucketScheduleRequest,
} from "./transport";

export type BitbucketLoadState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; view: BitbucketConnectionView };

export type EmergencySettingsState =
  | { kind: "hidden" }
  | { kind: "loading" }
  | { kind: "error"; retry: () => void }
  | { kind: "ready"; settings: TestSetting[]; canEdit: boolean };

const ADMINISTER_REQUIRES = "workspace_administration:workspace";
const READ_TESTS_REQUIRES = viewRequirements.tests?.requires ?? "contribution:own_controls | test_settings:workspace | reviewer";
const CHANGE_TEST_SETTINGS_REQUIRES = sectionRequirements.changeTestSettings.requires;

function emergencySettingsFrom(rule: TestRuleDetail | undefined): TestSetting[] {
  if (!rule) return [];
  const byKey = new Map(rule.settings.map((setting) => [setting.key, setting]));
  return EMERGENCY_SETTING_KEYS
    .map((key) => byKey.get(key))
    .filter((setting): setting is TestSetting => setting !== undefined);
}

/**
 * Coordinates Bitbucket Cloud connection queries, capability gating, and mutations.
 *
 * Every `/api/connectors/bitbucket*` endpoint requires `Members(ADMINISTER)` (`workspace_administration:workspace`).
 * Emergency-change settings live on `/api/test-catalog/bitbucket-merged-pr-approved` (`READ_TESTS` to read,
 * `test_settings:workspace` to write). Capabilities are checked against both the session and server-returned member.
 */
export function useBitbucketConnection(access: WorkspaceAccess) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const toast = useActionToast();

  const connectionQuery = useQuery(bitbucketConnectionQuery(access));
  const effectiveAccess = connectionQuery.data?.access ?? access;

  const canAdminister = useMemo(
    () => meets(access, ADMINISTER_REQUIRES) && meets(effectiveAccess, ADMINISTER_REQUIRES),
    [access, effectiveAccess],
  );
  const canReadTests = useMemo(
    () => meets(access, READ_TESTS_REQUIRES) && meets(effectiveAccess, READ_TESTS_REQUIRES),
    [access, effectiveAccess],
  );
  const canEditTestSettings = useMemo(
    () => meets(access, CHANGE_TEST_SETTINGS_REQUIRES) && meets(effectiveAccess, CHANGE_TEST_SETTINGS_REQUIRES),
    [access, effectiveAccess],
  );

  const load: BitbucketLoadState = useMemo(() => {
    if (connectionQuery.data) return { kind: "ready", view: connectionQuery.data };
    if (connectionQuery.isError && !connectionQuery.isFetching) {
      if (connectionQuery.error instanceof ApiError && connectionQuery.error.status === 404) {
        return { kind: "unavailable" };
      }
      return { kind: "error" };
    }
    return { kind: "loading" };
  }, [connectionQuery.data, connectionQuery.isError, connectionQuery.isFetching, connectionQuery.error]);

  const emergencyRuleEnabled = load.kind === "ready" && load.view.configured && canReadTests;
  const emergencyQuery = useQuery(bitbucketEmergencyRuleQuery(access, emergencyRuleEnabled));

  const setView = useCallback(
    (next: BitbucketConnectionView) => {
      queryClient.setQueryData(bitbucketConnectionKeys.connection(access), next);
    },
    [access, queryClient],
  );

  const refreshConnection = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: bitbucketConnectionKeys.connection(access), exact: true });
  }, [access, queryClient]);

  const refreshEmergencyRule = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: bitbucketConnectionKeys.emergencyRule(access), exact: true });
  }, [access, queryClient]);

  const refreshAll = useCallback(() => {
    refreshConnection();
    if (emergencyRuleEnabled) refreshEmergencyRule();
  }, [refreshConnection, refreshEmergencyRule, emergencyRuleEnabled]);

  const emergencyState: EmergencySettingsState = useMemo(() => {
    if (!canReadTests) return { kind: "hidden" };
    if (emergencyQuery.data) {
      return {
        kind: "ready",
        settings: emergencySettingsFrom(emergencyQuery.data),
        canEdit: canEditTestSettings,
      };
    }
    if (emergencyQuery.isError && !emergencyQuery.isFetching) {
      return { kind: "error", retry: refreshEmergencyRule };
    }
    return { kind: "loading" };
  }, [canReadTests, canEditTestSettings, emergencyQuery.data, emergencyQuery.isError, emergencyQuery.isFetching, refreshEmergencyRule]);

  const connectMutation = useMutation({
    mutationFn: (input: BitbucketConnectRequest) => connectBitbucketWorkspace(access, input),
    onSuccess: (next) => {
      setView(next);
      toast.done(t("providers.bitbucket.connectedTo", { v0: next.connection?.bbWorkspace ?? "Bitbucket Cloud" }));
    },
  });

  const disconnectMutation = useMutation({
    mutationFn: () => disconnectBitbucketWorkspace(access),
    onSuccess: (next) => {
      setView(next);
      toast.done(t("providers.bitbucket.bitbucketCloudIsDisconnected"));
      readAgainAfterKeyDeleted(queryClient, access, "bitbucket");
    },
  });

  const runMutation = useMutation({
    mutationFn: () => runBitbucketCollection(access),
    onSuccess: (next) => {
      setView(next);
      toast.done(t("providers.bitbucket.bitbucketCloudCollectionRunCompleted"));
    },
  });

  const scheduleMutation = useMutation({
    mutationFn: (input: BitbucketScheduleRequest) => configureBitbucketSchedule(access, input),
    onSuccess: setView,
  });

  const repositoryDecisionMutation = useMutation({
    mutationFn: ({ repositoryUuid, input }: { repositoryUuid: string; input: BitbucketDecideRepositoryRequest }) =>
      decideBitbucketRepository(access, repositoryUuid, input),
    onSuccess: (view) => {
      setView(view);
      // Taking a repository out of scope, or back in, changes which results count.
      void queryClient.invalidateQueries({ queryKey: testCatalogKey(access), exact: true });
    },
  });

  const retrospectiveApprovalMutation = useMutation({
    mutationFn: (input: BitbucketRetrospectiveApprovalRequest) =>
      recordBitbucketRetrospectiveApproval(access, input),
    onSuccess: (record) => {
      queryClient.setQueryData<BitbucketConnectionView>(
        bitbucketConnectionKeys.connection(access),
        (current) => {
          if (!current) return current;
          const rest = current.retrospectiveApprovals.filter(
            (existing) => !(
              existing.repositoryUuid === record.repositoryUuid
              && existing.pullRequestId === record.pullRequestId
            ),
          );
          return { ...current, retrospectiveApprovals: [record, ...rest] };
        },
      );
      refreshConnection();
      toast.done(t("providers.common.retrospectiveApprovalRecorded"));
    },
  });

  const manualEvidenceMutation = useMutation({
    mutationFn: (input: BitbucketManualEvidenceRequest) => recordBitbucketManualEvidence(access, input),
    onSuccess: (record) => {
      queryClient.setQueryData<BitbucketConnectionView>(
        bitbucketConnectionKeys.connection(access),
        (current) => {
          if (!current) return current;
          const rest = current.manualEvidence.filter((existing) => existing.id !== record.id);
          return { ...current, manualEvidence: [record, ...rest] };
        },
      );
      refreshConnection();
      toast.done(t("providers.bitbucket.manualEvidenceRecorded"));
    },
  });

  const emergencySettingMutation = useMutation({
    mutationFn: ({ key, change }: { key: string; change: SettingChange }) =>
      changeSetting(access, EMERGENCY_RULE_ID, key, change),
    onSuccess: (settings) => {
      queryClient.setQueryData<TestRuleDetail>(
        bitbucketConnectionKeys.emergencyRule(access),
        (current) => (current ? { ...current, settings } : current),
      );
    },
  });

  const runNow = useCallback(() => {
    runMutation.mutate(undefined, {
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(runErrorMessage(error), {
          retry: error instanceof ApiError && (error.status === 404 || error.status === 409) ? undefined : runNow,
        });
        if (error instanceof ApiError && (error.status === 404 || error.status === 409)) {
          refreshConnection();
        }
      },
    });
  }, [runMutation, toast, refreshConnection]);

  const disableSchedule = useCallback(() => {
    const intervalHours = connectionQuery.data?.connection?.intervalHours ?? null;
    scheduleMutation.mutate(
      { scheduleEnabled: false, intervalHours },
      {
        onSuccess: () => toast.done(t("providers.common.scheduleTurnedOff")),
        onError: (error) => {
          if (isAuthError(error)) return;
          toast.failed(scheduleErrorMessage(error));
          refreshConnection();
        },
      },
    );
  }, [connectionQuery.data, scheduleMutation, toast, refreshConnection]);

  return {
    load,
    canAdminister,
    emergencyState,
    refreshFailure: connectionQuery.isRefetchError && connectionQuery.dataUpdatedAt > 0
      ? { loadedAt: new Date(connectionQuery.dataUpdatedAt).toISOString(), retry: refreshAll }
      : null,
    refreshAll,
    refreshConnection,
    runNow,
    disableSchedule,
    connectMutation,
    disconnectMutation,
    runMutation,
    scheduleMutation,
    repositoryDecisionMutation,
    retrospectiveApprovalMutation,
    manualEvidenceMutation,
    emergencySettingMutation,
  };
}
