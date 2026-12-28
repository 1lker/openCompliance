import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNullableTimestamp, isRecord, isTimestamp } from "../shared/decoders";

export type Websites = components["schemas"]["Websites"];
export type Website = components["schemas"]["Website"];
export type WebsiteResult = components["schemas"]["WebsiteResult"];
type WebsiteObservation = components["schemas"]["WebsiteObservation"];

const WEBSITES_PATH = "/api/websites";

const outcomes = ["passed", "failed", "insufficient_evidence", "not_applicable"];

function isObservation(value: unknown): value is WebsiteObservation {
  return isRecord(value) && typeof value.label === "string" && typeof value.detail === "string"
    && typeof value.source === "string" && isTimestamp(value.observedAt);
}

function isResult(value: unknown): value is WebsiteResult {
  return isRecord(value) && typeof value.ruleId === "string" && typeof value.title === "string"
    && typeof value.statement === "string" && typeof value.howToFix === "string"
    && typeof value.outcome === "string" && outcomes.includes(value.outcome)
    && typeof value.coverage === "string" && typeof value.description === "string" && isTimestamp(value.checkedAt)
    && Array.isArray(value.observations) && value.observations.every(isObservation);
}

function isWebsite(value: unknown): value is Website {
  return isRecord(value) && typeof value.name === "string"
    && isNullableTimestamp(value.lastCheckedAt) && isTimestamp(value.addedAt)
    && Array.isArray(value.results) && value.results.every(isResult);
}

function decode(payload: Record<string, unknown>): Websites {
  const { schedule, lastRun } = payload;
  if (!isRecord(payload.access) || !Array.isArray(payload.websites) || !payload.websites.every(isWebsite)
    || typeof payload.running !== "boolean"
    || !(schedule === null || (isRecord(schedule) && typeof schedule.intervalHours === "number"
      && isTimestamp(schedule.nextRunAt)))
    || !(lastRun === null || (isRecord(lastRun) && isTimestamp(lastRun.finishedAt) && typeof lastRun.complete === "boolean"))) {
    throw new Error("Invalid websites");
  }
  return payload as unknown as Websites;
}

function write(access: WorkspaceAccess, path: string, method: "POST" | "PUT" | "DELETE", body?: object) {
  return requestControlPayload(path, access, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
}

export async function loadWebsites(access: WorkspaceAccess, signal: AbortSignal): Promise<Websites> {
  return decode(await requestControlPayload(WEBSITES_PATH, access, { signal }));
}

/** Lists a website under the host name in what was typed; the server reads it out and answers how it is stored. */
export async function addWebsite(access: WorkspaceAccess, name: string): Promise<Websites> {
  return decode(await write(access, WEBSITES_PATH, "POST", { name }));
}

export async function removeWebsite(access: WorkspaceAccess, name: string): Promise<Websites> {
  return decode(await write(access, `${WEBSITES_PATH}/${encodeURIComponent(name)}`, "DELETE"));
}

export async function setWebsiteSchedule(access: WorkspaceAccess, intervalHours: number): Promise<Websites> {
  return decode(await write(access, `${WEBSITES_PATH}/schedule`, "PUT", { intervalHours }));
}

/** Turns the schedule off. The listed websites stay, and Run now still reads them. */
export async function clearWebsiteSchedule(access: WorkspaceAccess): Promise<Websites> {
  return decode(await write(access, `${WEBSITES_PATH}/schedule`, "DELETE"));
}

export async function runWebsites(access: WorkspaceAccess): Promise<Websites> {
  return decode(await write(access, `${WEBSITES_PATH}/run`, "POST"));
}
