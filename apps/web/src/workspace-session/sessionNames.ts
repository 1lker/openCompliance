import { queryOptions, useQuery } from "@tanstack/react-query";
import { loadSession, type WorkspaceAccess } from "../api";
import { sameAccess, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";

/** What the account row calls a workspace no administrator has named yet: never its ID. */
export const UNNAMED_WORKSPACE_LABEL = "Workspace";

/** The two names the session carries; each is absent until there is one to show. */
export type SessionNames = { displayName?: string; workspaceName?: string };

/** The names `/api/session` answered with, which a rename replaces without reading the session again. */
export const sessionNamesKeys = {
  all: (access: WorkspaceAccess) => ["session-names", ...sessionScopeKey(access)] as const,
};

export const SESSION_NAMES_STALE_TIME_MS = 30_000;

function namesOf({ displayName, workspaceName }: WorkspaceAccess): SessionNames {
  return { displayName, workspaceName };
}

/**
 * The member's display name and the workspace's, read from the session. A name is not part of the session's
 * scope, so a rename never replaces the verified session: the names live in their own query, which starts from the
 * session that was verified and which the workspace rename writes into.
 */
export function sessionNamesQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: sessionNamesKeys.all(access),
    queryFn: async ({ signal }): Promise<SessionNames> => {
      const session = await loadSession(withRequestTimeout(signal));
      if (!sameAccess(access, session)) throw new Error("The session changed while its names were read");
      return namesOf(session);
    },
    initialData: () => namesOf(access),
    staleTime: SESSION_NAMES_STALE_TIME_MS,
    retry: false,
    meta: { shellBackground: true },
  });
}

export function useSessionNames(access: WorkspaceAccess): SessionNames {
  return useQuery(sessionNamesQuery(access)).data;
}
