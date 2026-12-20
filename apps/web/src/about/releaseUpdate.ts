import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { meets } from "../workspace-session/capabilities";

/** Who may read `/api/release-update`: the administrators who run the server's updates. */
const READ_RELEASE_UPDATE = "workspace_administration:workspace";

/**
 * The server asks GitHub at most twice a day, so the page reads its answer once an hour: an administrator who
 * keeps the app open sees a new release the same day.
 */
const RELEASE_UPDATE_STALE_MS = 60 * 60 * 1000;

const RELEASE_NAME = /^[0-9]+\.[0-9]+\.[0-9]+$/;
/** Release notes live on this repository's releases page only, whatever the answer says. */
const NOTES_PREFIX = "https://github.com/1lker/openCompliance/releases/tag/v";

/** A newer release than the server's, with its release notes. */
export type NewerRelease = { version: string; notesUrl: string };

/** The newer release the server knows of, or `null` when it runs the newest, cannot tell or does not check. */
export async function loadNewerRelease(signal?: AbortSignal): Promise<NewerRelease | null> {
  const response = await fetch("/api/release-update", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  const body: unknown = await response.json();
  if (!isRecord(body) || body.status !== "available" || !isRecord(body.latest)) return null;
  const { version, notesUrl } = body.latest;
  if (typeof version !== "string" || !RELEASE_NAME.test(version) || notesUrl !== `${NOTES_PREFIX}${version}`) {
    return null;
  }
  return { version, notesUrl };
}

/** Whether this member is told about new releases. */
export function seesReleaseUpdates(access: WorkspaceAccess | undefined): access is WorkspaceAccess {
  return access !== undefined && meets(access, READ_RELEASE_UPDATE);
}

/** Read only for a member who sees release updates; for anyone else the query stays idle. */
export function newerReleaseQuery(access: WorkspaceAccess | undefined) {
  const sees = seesReleaseUpdates(access);
  return queryOptions({
    queryKey: ["release-update", ...(sees ? sessionScopeKey(access) : [])],
    queryFn: ({ signal }) => loadNewerRelease(signal),
    enabled: sees,
    // A failed check only leaves the notice out: it never stands for an expired session or a refusal.
    meta: { shellBackground: true },
    retry: false,
    staleTime: RELEASE_UPDATE_STALE_MS,
  });
}
