import { queryOptions } from "@tanstack/react-query";
import { loadAuthentication, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "./queryClient";

/** Whether this server signs people in with shared single sign-on (OpenID Connect), read once per session scope. */
export function authenticationQueryOptions(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: ["authentication", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => loadAuthentication(signal),
    meta: { shellBackground: true },
    retry: false,
    staleTime: 60_000,
  });
}
