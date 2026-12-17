import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { processingActivityKeys } from "../processing-activities/queries";
import { vendorKeys } from "../vendors/queries";
import { assessmentKeys as keys } from "./keys";
import { readApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { isRoleRestricted } from "../workspace-session/selectors";

type Schema = components["schemas"];
export type Kind = "dpia" | "transfer";
export type Version = Schema["AssessmentVersion"];
export type Fields = Schema["AssessmentFields"];
export type Harm = Schema["SubjectRisk"];
export type Options = Schema["AssessmentOptions"];
export const viewOf = (kind: Kind) => (kind === "dpia" ? "dpias" : "transfer-assessments");
export const canManage = (access: WorkspaceAccess) => !isRoleRestricted(access, "processing-activities");

const base = "/api/privacy-assessments";
async function request<T>(path: string, init: RequestInit, signal?: AbortSignal): Promise<T> {
  const response = await fetch(base + path, { ...init, cache: "no-store", signal: withRequestTimeout(signal) });
  if (!response.ok) throw await readApiError(response);
  return response.json();
}

export function useAssessments(
  access: WorkspaceAccess,
  kind: Kind,
  filters: Record<string, string>,
  enabled = true,
) {
  return useQuery({
    queryKey: [...keys.pages(access, kind), filters],
    queryFn: ({ signal }) =>
      request<Schema["AssessmentPage"]>("?" + new URLSearchParams({ kind, ...filters }), {}, signal),
    staleTime: 0,
    gcTime: 0,
    enabled,
  });
}

export function useOptions(access: WorkspaceAccess, enabled: boolean) {
  return useQuery({
    queryKey: keys.options(access),
    queryFn: ({ signal }) => request<Options>("/options", {}, signal),
    enabled: enabled && canManage(access),
    staleTime: 0,
  });
}

export function useSaveAssessment(access: WorkspaceAccess, kind: Kind) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: Omit<Schema["SaveAssessment"], "workspaceId" | "memberId" | "kind">) =>
      request<string>("", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...input, kind, workspaceId: access.workspaceId, memberId: access.memberId }),
      }),
    onSuccess: async (_, input) => {
      const activity = input.activityIds[0];
      await Promise.all([
        client.invalidateQueries({ queryKey: keys.pages(access, kind) }),
        ...(kind === "transfer" && input.vendorId
          ? [client.invalidateQueries({ queryKey: [...vendorKeys.all(access), "transfers", input.vendorId] })]
          : []),
        ...(kind === "dpia" && activity
          ? [
              client.invalidateQueries({ queryKey: keys.options(access), exact: true }),
              client.invalidateQueries({ queryKey: processingActivityKeys.detail(access, activity) }),
              client.invalidateQueries({ queryKey: processingActivityKeys.lists(access) }),
            ]
          : []),
      ]);
    },
  });
}

export function useSelection(access: WorkspaceAccess, kind: Kind, id: string) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ engagementId, selected }: { engagementId: string; selected: boolean }) =>
      request<boolean>("/selection", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          kind,
          id,
          engagementId,
          selected,
        }),
      }),
    onSuccess: () => client.invalidateQueries({ queryKey: keys.pages(access, kind) }),
  });
}
