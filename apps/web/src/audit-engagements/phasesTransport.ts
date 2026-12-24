import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { isNonEmptyString, isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import { isCalendarDate } from "../ui/format";
import { isMember } from "./helpers";
import { fetchJson } from "./http";

export type EngagementPhases = components["schemas"]["EngagementPhases"];
export type EngagementPhase = components["schemas"]["EngagementPhase"];
export type PhaseKind = components["schemas"]["PhaseKind"];
export type PhaseStatus = components["schemas"]["PhaseStatus"];
export type PhaseDates = components["schemas"]["PhaseDates"];

const KINDS: ReadonlySet<unknown> = new Set<PhaseKind>([
  "planning", "observation", "evidence", "fieldwork", "follow_ups", "report",
]);
export function isPhaseKind(value: unknown): value is PhaseKind {
  return KINDS.has(value);
}

const STATUSES: ReadonlySet<unknown> = new Set<PhaseStatus>(["done", "in_progress", "late", "upcoming", "no_requests"]);

function isDay(value: unknown): value is string {
  return typeof value === "string" && isCalendarDate(value);
}

function isCount(value: unknown) {
  return value === undefined || isNonNegativeSafeInteger(value);
}

function isPhase(value: unknown): value is EngagementPhase {
  return isRecord(value) && isPhaseKind(value.kind) && isDay(value.startsOn) && isDay(value.endsOn)
    && value.startsOn <= value.endsOn && STATUSES.has(value.status) && isCount(value.remaining) && isCount(value.total);
}

function phasesOf(payload: unknown, engagementId: string): EngagementPhases {
  if (!isRecord(payload) || !isMember(payload.access) || payload.engagementId !== engagementId
    || !isNonEmptyString(payload.engagementId) || !isDay(payload.today) || typeof payload.open !== "boolean"
    || !Array.isArray(payload.phases) || !payload.phases.every(isPhase)) {
    throw new Error("Invalid engagement phases");
  }
  return payload as EngagementPhases;
}

function path(engagementId: string) {
  return `/api/audit-engagements/${encodeURIComponent(engagementId)}/phases`;
}

/** The engagement's phases in plan order, each with its dates and where it stands on the server's UTC date. */
export async function listPhases(engagementId: string, signal: AbortSignal): Promise<EngagementPhases> {
  return phasesOf(await fetchJson(path(engagementId), { method: "GET", signal }), engagementId);
}

/** Saves the dates of every phase over the ones that were `read`, refused with `revision_changed` when one moved since, and answers the phases as they now stand. */
export async function savePhases(
  access: WorkspaceAccess,
  engagementId: string,
  read: readonly PhaseDates[],
  phases: readonly PhaseDates[],
  signal: AbortSignal,
): Promise<EngagementPhases> {
  const payload = await fetchJson(path(engagementId), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, phases, expectedPhases: read }),
    signal,
  });
  return phasesOf(payload, engagementId);
}

/** Whole days from one calendar day to another; both are server days, never this device's clock. */
export function daysBetween(from: string, to: string): number {
  return Math.round((Date.parse(to) - Date.parse(from)) / 86_400_000);
}
