import { useMutation, useQueryClient, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import {
  createRiskTreatmentItem,
  updateRiskTreatmentItem,
  type RiskTreatmentItemInput,
} from "./transport";

/** Query keys of the risk register, all scoped to the signed-in session. */
export const riskRegisterKeys = {
  all: (access: WorkspaceAccess) => ["risk-register", ...sessionScopeKey(access)] as const,
  risksAll: (access: WorkspaceAccess) => [...riskRegisterKeys.all(access), "risks"] as const,
  riskLists: (access: WorkspaceAccess) => [...riskRegisterKeys.risksAll(access), "list"] as const,
  risks: (access: WorkspaceAccess, q = "") => [...riskRegisterKeys.riskLists(access), q.trim()] as const,
  detail: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risksAll(access), riskId, "detail"] as const,
  revisions: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risksAll(access), riskId, "revisions"] as const,
  treatmentControls: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.risksAll(access), riskId, "treatment-controls"] as const,
  treatmentItems: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.all(access), "treatment-items", riskId] as const,
  controlChoices: (access: WorkspaceAccess) =>
    [...riskRegisterKeys.all(access), "treatment-item-control-choices"] as const,
};

/** Invalidates only the ISO 27001 ISMS readiness queries for the active session. */
export function invalidateIso27001Readiness(queryClient: QueryClient, access: WorkspaceAccess) {
  return queryClient.invalidateQueries({ queryKey: ["iso27001-isms", ...sessionScopeKey(access), "readiness"] });
}

function invalidateRiskAndReadiness(queryClient: QueryClient, access: WorkspaceAccess, riskId: string) {
  void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.treatmentItems(access, riskId) });
  void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
  void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.detail(access, riskId), exact: true });
  void invalidateIso27001Readiness(queryClient, access);
}

export function useCreateRiskTreatmentItem(access: WorkspaceAccess, riskId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ input, requestId, signal }: {
      input: RiskTreatmentItemInput;
      requestId: string;
      signal: AbortSignal;
    }) => createRiskTreatmentItem(access, riskId, input, requestId, signal),
    onSuccess: () => invalidateRiskAndReadiness(queryClient, access, riskId),
  });
}

export function useUpdateRiskTreatmentItem(access: WorkspaceAccess, riskId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ itemId, expectedRevision, input, signal }: {
      itemId: string;
      expectedRevision: number;
      input: RiskTreatmentItemInput;
      signal: AbortSignal;
    }) => updateRiskTreatmentItem(access, riskId, itemId, expectedRevision, input, signal),
    onSuccess: () => invalidateRiskAndReadiness(queryClient, access, riskId),
  });
}
