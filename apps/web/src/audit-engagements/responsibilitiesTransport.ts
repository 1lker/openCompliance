import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { sameMemberScope } from "../shared/access";
import { isRecord, isTimestamp } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { isMember } from "./helpers";
import { fetchJson, parseErrorResponse } from "./http";

/** Who held each program responsibility on the reading day of an engagement's period, and who changed inside it. */
export type EngagementResponsibilities = components["schemas"]["PeriodResponsibilities"];
export type PeriodResponsibility = components["schemas"]["PeriodResponsibility"];
export type PeriodHolderChange = components["schemas"]["PeriodHolderChange"];

const KEYS = new Set<unknown>([
  "program", "information_security", "infrastructure", "people_operations", "privacy",
] satisfies components["schemas"]["ResponsibilityKey"][]);

function path(engagementId: string) {
  return `/api/audit-engagements/${encodeURIComponent(engagementId)}/responsibilities`;
}

function isPersonOrNull(value: unknown) {
  return value === null || (isRecord(value) && typeof value.id === "string" && typeof value.displayName === "string");
}

function isResponsibility(value: unknown): value is PeriodResponsibility {
  return isRecord(value) && KEYS.has(value.key) && typeof value.name === "string" && typeof value.description === "string"
    && isPersonOrNull(value.holder) && (value.heldSince === null || isTimestamp(value.heldSince));
}

function isChange(value: unknown): value is PeriodHolderChange {
  return isRecord(value) && KEYS.has(value.key) && typeof value.name === "string" && isPersonOrNull(value.holder)
    && isPersonOrNull(value.previousHolder) && isTimestamp(value.changedAt);
}

function decode(payload: unknown, access: WorkspaceAccess): EngagementResponsibilities {
  if (!isRecord(payload) || !isMember(payload.access)) throw new Error("Invalid engagement responsibilities");
  if (!sameMemberScope(payload.access, access)) throw new ControlScopeError();
  const view = payload.responsibilities;
  if (!isRecord(view) || !isControlDate(view.periodFrom) || !isControlDate(view.periodUntil) || !isControlDate(view.asOf)
    || !Array.isArray(view.responsibilities) || !view.responsibilities.every(isResponsibility)
    || !Array.isArray(view.changes) || !view.changes.every(isChange)) {
    throw new Error("Invalid engagement responsibilities");
  }
  return {
    periodFrom: view.periodFrom,
    periodUntil: view.periodUntil,
    asOf: view.asOf,
    responsibilities: view.responsibilities,
    changes: view.changes,
  };
}

/** Reads the responsibilities an engagement shares with its audit team (operator or assigned reviewer). */
export async function readEngagementResponsibilities(
  access: WorkspaceAccess,
  engagementId: string,
  signal?: AbortSignal,
): Promise<EngagementResponsibilities> {
  return decode(await fetchJson(path(engagementId), { method: "GET", signal: withRequestTimeout(signal) }), access);
}

/** Shares the program responsibilities with the engagement's audit team (program managers only). */
export async function shareEngagementResponsibilities(
  access: WorkspaceAccess,
  engagementId: string,
  signal?: AbortSignal,
): Promise<EngagementResponsibilities> {
  const payload = await fetchJson(path(engagementId), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
    signal: withRequestTimeout(signal),
  });
  return decode(payload, access);
}

/** Stops sharing the program responsibilities with the engagement's audit team; sends no body. */
export async function unshareEngagementResponsibilities(engagementId: string, signal?: AbortSignal): Promise<void> {
  const response = await fetch(path(engagementId), { method: "DELETE", cache: "no-store", signal: withRequestTimeout(signal) });
  if (!response.ok) throw await parseErrorResponse(response);
}
