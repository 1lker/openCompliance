import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { loadCookieDashboard, publishCookieBanner, type BannerDraft } from "./transport";

export const cookieBannerKeys = {
  dashboard: (access: WorkspaceAccess) => ["cookie-banner", ...sessionScopeKey(access), "dashboard"] as const,
};

export function useCookieDashboard(access: WorkspaceAccess) {
  return useQuery({
    queryKey: cookieBannerKeys.dashboard(access),
    queryFn: ({ signal }) => loadCookieDashboard(access, signal),
    gcTime: 0,
    refetchOnWindowFocus: false,
  });
}

export function usePublishCookieBanner(access: WorkspaceAccess) {
  const client = useQueryClient();
  const queryKey = cookieBannerKeys.dashboard(access);
  return useMutation({
    mutationFn: (draft: BannerDraft) => publishCookieBanner(access, draft),
    onSuccess: async dashboard => {
      await client.cancelQueries({ queryKey, exact: true });
      client.setQueryData(queryKey, dashboard);
    },
  });
}
