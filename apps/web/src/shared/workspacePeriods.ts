import { queryOptions, useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "./access";
import { ApiError, errorCodeFromPayload } from "./apiError";
import { isRecord } from "./decoders";
import { withRequestTimeout } from "./timeouts";

/** The periods a company chooses for itself on Settings > Workspace. */
export type WorkspacePeriods = components["schemas"]["WorkspacePeriodSettings"];

/** The built-in periods, the same as the API's (`apps/api/crates/core/src/workspace_periods.rs`). */
export const DEFAULT_PERIODS: WorkspacePeriods = {
  criticalDays: 30,
  highDays: 30,
  mediumDays: 90,
  lowDays: 180,
  proofNoticeDays: 30,
  auditorAccessMaxDays: null,
  apiAccessMaxDays: null,
};

const REQUIRED_DAYS = ["criticalDays", "highDays", "mediumDays", "lowDays", "proofNoticeDays"] as const;
const OPTIONAL_DAYS = ["auditorAccessMaxDays", "apiAccessMaxDays"] as const;

function decode(value: unknown): WorkspacePeriods {
  if (
    !isRecord(value)
    || REQUIRED_DAYS.some((key) => typeof value[key] !== "number")
    || OPTIONAL_DAYS.some((key) => value[key] !== null && typeof value[key] !== "number")
  ) {
    throw new Error("Invalid workspace periods");
  }
  return Object.fromEntries([...REQUIRED_DAYS, ...OPTIONAL_DAYS].map((key) => [key, value[key]])) as WorkspacePeriods;
}

async function send(init: RequestInit): Promise<WorkspacePeriods> {
  const response = await fetch("/api/workspace/periods", { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload, response.headers.get("x-request-id") ?? undefined);
  }
  return decode(payload);
}

export const workspacePeriodsKeys = {
  read: (access: WorkspaceAccess) => ["workspace-periods", ...sessionScopeKey(access)] as const,
};

export function workspacePeriodsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: workspacePeriodsKeys.read(access),
    queryFn: ({ signal }) => send({ signal: withRequestTimeout(signal) }),
  });
}

export function saveWorkspacePeriods(periods: WorkspacePeriods) {
  return send({
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(periods),
    signal: withRequestTimeout(),
  });
}

/** The workspace's periods for a form's suggestion: the built-in ones until they are read. The API decides. */
export function useWorkspacePeriods(access: WorkspaceAccess): WorkspacePeriods {
  return useQuery(workspacePeriodsQuery(access)).data ?? DEFAULT_PERIODS;
}

/** The days a finding of `severity` may stay open. */
export function severityDays(periods: WorkspacePeriods, severity: "critical" | "high" | "medium" | "low"): number {
  return periods[`${severity}Days`];
}
