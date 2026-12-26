import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import { HIDEABLE_AREAS, type HideableArea } from "../workspace-nav";

const AREA_BLOCKS = [
  "public_page",
  "waiting_requests",
  "unapproved_documents",
  "open_questionnaires",
  "visitor_questionnaires",
] as const;

/** What switching one feature off puts out of sight. */
export type AreaUse = {
  /** The active frameworks with a requirement whose proof is kept in the feature, by the name a reader knows. */
  frameworks: readonly string[];
  open: number;
  overdue: number;
  hasRecords: boolean;
  /** Why the feature cannot be switched off now. */
  blocked?: (typeof AREA_BLOCKS)[number];
};

const isCount = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

function decodeAreaUse(value: unknown): readonly [HideableArea, AreaUse] {
  const area = isRecord(value) ? HIDEABLE_AREAS.find((known) => known === value.area) : undefined;
  if (!isRecord(value) || !area) throw new Error("Invalid feature");
  const { frameworks, open, overdue, hasRecords } = value;
  const blocked = AREA_BLOCKS.find((known) => known === value.blocked);
  if (!Array.isArray(frameworks) || !frameworks.every((name) => typeof name === "string") || !isCount(open)
    || !isCount(overdue) || typeof hasRecords !== "boolean" || (value.blocked !== undefined && !blocked)) {
    throw new Error("Invalid feature");
  }
  return [area, { frameworks, open, overdue, hasRecords, blocked }];
}

async function readAreaUse(access: WorkspaceAccess, signal: AbortSignal): Promise<Partial<Record<HideableArea, AreaUse>>> {
  const response = await fetch("/api/workspace/areas/usage", { cache: "no-store", signal });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload, response.headers.get("x-request-id") ?? undefined);
  }
  if (!isRecord(payload) || !isRecord(payload.access) || payload.access.workspaceId !== access.workspaceId
    || !Array.isArray(payload.areas)) {
    throw new Error("Invalid features");
  }
  return Object.fromEntries(payload.areas.map(decodeAreaUse));
}

export const areaUseKeys = {
  read: (access: WorkspaceAccess) => ["workspace-area-use", ...sessionScopeKey(access)] as const,
};

export function areaUseQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: areaUseKeys.read(access),
    staleTime: STALE_TIME.sameScreen,
    queryFn: ({ signal }) => readAreaUse(access, withRequestTimeout(signal)),
  });
}
