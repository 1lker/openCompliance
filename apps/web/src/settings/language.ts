import { queryOptions, skipToken, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import type { WorkspaceAccess } from "../api";
import { requestWorkspaceRoleResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { applyLanguage, isLanguage, type Language, type Preference } from "../i18n";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";

export type LanguageSettings = { language: Preference; workspaceDefault: Language };
type LanguageChange = { target: "account"; language: Preference } | { target: "workspace"; language: Language };

async function requestLanguages(
  access: WorkspaceAccess,
  path: keyof paths,
  options: RequestInit,
): Promise<LanguageSettings> {
  const { payload } = await requestWorkspaceRoleResponse(path, access, access.role, options);
  const { language, workspaceDefault } = payload;
  if (typeof language !== "string" || typeof workspaceDefault !== "string") {
    throw new Error("Invalid language settings");
  }
  // A different release may have saved a language this web bundle does not ship.
  return {
    language: isLanguage(language) ? language : "auto",
    workspaceDefault: isLanguage(workspaceDefault) ? workspaceDefault : "en",
  };
}

export function languageQuery(access?: WorkspaceAccess) {
  return queryOptions({
    queryKey: ["language-settings", ...(access ? sessionScopeKey(access) : [])] as const,
    queryFn: access && access.workspaceId !== "demo"
      ? ({ signal }) => requestLanguages(access, "/api/language-settings", { signal: withRequestTimeout(signal) })
      : skipToken,
    staleTime: 30_000,
  });
}

/** Only the active session's query drives the document, including after a save or a device change. */
export function useSessionLanguage(access: WorkspaceAccess | undefined, resolved: boolean) {
  const { data, isError } = useQuery({ ...languageQuery(access), meta: { shellBackground: true } });
  useEffect(() => {
    if (data) applyLanguage(data.language, data.workspaceDefault);
    else if (resolved && (!access || access.workspaceId === "demo" || isError)) applyLanguage("auto", "en");
  }, [access, data, isError, resolved]);
}

export function useSaveLanguage(access: WorkspaceAccess) {
  const cache = useQueryClient();
  const { queryKey } = languageQuery(access);
  return useMutation({
    mutationKey: queryKey,
    scope: { id: JSON.stringify(queryKey) },
    mutationFn: ({ target, language }: LanguageChange) => {
      const body: components["schemas"]["SetLanguage"] = {
        workspaceId: access.workspaceId, memberId: access.memberId, language,
      };
      return requestLanguages(access, target === "account" ? "/api/me/language" : "/api/workspace/language", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: withRequestTimeout(),
      });
    },
    onSuccess: async (saved) => {
      // A background read started before the write must not undo the returned settings.
      await cache.cancelQueries({ queryKey, exact: true });
      cache.setQueryData<LanguageSettings>(queryKey, (previous) => previous && saved);
    },
  });
}
