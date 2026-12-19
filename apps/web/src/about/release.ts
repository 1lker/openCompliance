import { i18n } from "../i18n";
import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { STALE_TIME } from "../shared/queryTiming";

const RELEASE_NAME = /^[A-Za-z0-9._+-]{1,64}$/;

/** The release the server runs, as `/api/health/live` names it: `0.1.2`, `main-<commit>` or `dev`. */
export async function loadRelease(signal?: AbortSignal): Promise<string> {
  const response = await fetch("/api/health/live", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);

  const health: unknown = await response.json();
  if (!isRecord(health) || typeof health.version !== "string" || !RELEASE_NAME.test(health.version)) {
    throw new Error("Invalid health response");
  }
  return health.version;
}

/** How About shows a release: a build the image workflow did not make has no release name. */
export function releaseLabel(release: string): string {
  return release === "dev" ? i18n.t("shell-home:about.dev") : release;
}

/** The server's release does not change while the page is open: one request, never retried. */
export const releaseQuery = {
  queryKey: ["server-release"],
  queryFn: ({ signal }: { signal: AbortSignal }) => loadRelease(signal),
  staleTime: STALE_TIME.never,
  gcTime: Infinity,
  retry: false,
} as const;
