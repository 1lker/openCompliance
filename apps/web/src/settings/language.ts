import { queryOptions, skipToken, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import type { WorkspaceAccess } from "../api";
import { requestWorkspaceRoleResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { applyLanguage, fallbackLanguage, isLanguage, type Language, type Preference } from "../i18n";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { STALE_TIME } from "../shared/queryTiming";

export type LanguageScope = WorkspaceAccess | "demo";
export type LanguageSettings = Omit<components["schemas"]["LanguageSettings"], "access"> & { temporary?: boolean };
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
  // Preserve a choice from a newer bundle, even when this picker cannot offer it.
  return { language, workspaceDefault, nameManagedByDirectory: payload.nameManagedByDirectory === true };
}

// A demo has no identity provider, so nothing but the visitor sets a name there.
const demoSettings = { workspaceDefault: fallbackLanguage, nameManagedByDirectory: false };

// Store the demo choice separately from the resolved first-paint language. Auto must keep
// following the browser on reload, even when it previously resolved to an explicit code.
const demoKey = "open-compliance.demo-language";

function readDemoLanguage(): LanguageSettings {
  try {
    const value = localStorage.getItem(demoKey);
    return { ...demoSettings, language: value && isLanguage(value) ? value : "auto" };
  } catch {
    return { ...demoSettings, language: "auto", temporary: true };
  }
}

function saveDemoLanguage(language: Preference): LanguageSettings {
  try {
    if (language === "auto") localStorage.removeItem(demoKey);
    else localStorage.setItem(demoKey, language);
    return { ...demoSettings, language };
  } catch {
    return { ...demoSettings, language, temporary: true };
  }
}

/** Public demos can have either a demo identity or no session at all. */
export function languageMember(scope?: LanguageScope) {
  return scope && scope !== "demo" && scope.workspaceId !== "demo" ? scope : undefined;
}

export function languageQuery(scope?: LanguageScope) {
  const member = languageMember(scope);
  const local = scope !== undefined && !member;
  return queryOptions({
    queryKey: ["language-settings", ...(member ? sessionScopeKey(member) : [local ? "demo" : "signed-out"])] as const,
    queryFn: member
      ? ({ signal }) => requestLanguages(member, "/api/language-settings", { signal: withRequestTimeout(signal) })
      : local ? readDemoLanguage : skipToken,
    initialData: local ? readDemoLanguage : undefined,
    staleTime: local ? STALE_TIME.never : STALE_TIME.short,
  });
}

/** Only the active session's query drives the document, including after a save or a device change. */
export function useSessionLanguage(scope: LanguageScope | undefined, resolved: boolean) {
  const { data, isError } = useQuery({ ...languageQuery(scope), meta: { shellBackground: true } });
  const signedOut = resolved && !scope;
  useEffect(() => {
    if (data) applyLanguage(data.language, data.workspaceDefault);
    else if (signedOut || isError) applyLanguage("auto", fallbackLanguage);
  }, [data, isError, signedOut]);
}

export function useSaveLanguage(access: LanguageScope) {
  const cache = useQueryClient();
  const { queryKey } = languageQuery(access);
  const member = languageMember(access);
  return useMutation({
    mutationKey: queryKey,
    scope: { id: JSON.stringify(queryKey) },
    networkMode: member ? "online" : "always",
    mutationFn: async ({ target, language }: LanguageChange) => {
      if (!member) return saveDemoLanguage(language);
      const body: components["schemas"]["SetLanguage"] = {
        workspaceId: member.workspaceId, memberId: member.memberId, language,
      };
      return requestLanguages(member, target === "account" ? "/api/me/language" : "/api/workspace/language", {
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
