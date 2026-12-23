import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";

/** Where `Send feedback` leads: this project's GitHub, or the address the server's operator named. */
export type FeedbackDestination = { kind: "github" } | { kind: "address"; address: string };

/** The addresses an operator may name (`OPEN_COMPLIANCE_FEEDBACK`); the server refuses any other at start. */
const OPERATOR_ADDRESS = /^(https:\/\/|mailto:)/;

/** The destination for this member, or `null` when it is turned off or not offered to them. */
async function loadFeedbackDestination(signal: AbortSignal): Promise<FeedbackDestination | null> {
  const response = await fetch("/api/feedback", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  const body: unknown = await response.json();
  if (!isRecord(body)) return null;
  if (body.destination === "github") return { kind: "github" };
  if (body.destination === "address" && typeof body.address === "string" && OPERATOR_ADDRESS.test(body.address)) {
    return { kind: "address", address: body.address };
  }
  return null;
}

/** The server's setting does not change while it runs. A failed read only leaves the entry out. */
export function feedbackDestinationQuery(access: WorkspaceAccess | undefined) {
  return queryOptions({
    queryKey: ["feedback-destination", ...(access ? sessionScopeKey(access) : [])],
    queryFn: ({ signal }) => loadFeedbackDestination(withRequestTimeout(signal)),
    enabled: access !== undefined,
    meta: { shellBackground: true },
    retry: false,
    staleTime: STALE_TIME.never,
  });
}
