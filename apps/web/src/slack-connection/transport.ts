import { ApiError } from "../api";
import type { components } from "../generated/schema";
import { REQUEST_TIMEOUT_MS } from "../requestTimeout";

export type SlackConnection = components["schemas"]["SlackConnection"];
export type SlackSchedule = components["schemas"]["SlackScheduleRequest"];
export type SlackTestResult = components["schemas"]["SlackTestResult"];

const BASE = "/api/connectors/slack";

async function request<T>(path: string, init: RequestInit, signal?: AbortSignal): Promise<T> {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const response = await fetch(`${BASE}${path}`, {
    credentials: "same-origin",
    headers: { Accept: "application/json", ...(init.body ? { "Content-Type": "application/json" } : {}) },
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    ...init,
  });
  if (!response.ok) throw new ApiError(response.status);
  return (await response.json()) as T;
}

export function readSlackConnection(signal?: AbortSignal): Promise<SlackConnection> {
  return request<SlackConnection>("", { method: "GET" }, signal);
}

export function startSlackInstall(schedule: SlackSchedule): Promise<{ authorizationUrl: string | null }> {
  return request("/start", { method: "POST", body: JSON.stringify(schedule) });
}

export function scheduleSlackTests(schedule: SlackSchedule): Promise<SlackConnection> {
  return request("/schedule", { method: "POST", body: JSON.stringify(schedule) });
}

export function verifySlackConnection(): Promise<SlackConnection> {
  return request("/verify", { method: "POST" });
}

export function runSlackTests(): Promise<SlackConnection> {
  return request("/run", { method: "POST" });
}

export function disconnectSlack(): Promise<SlackConnection> {
  return request("/disconnect", { method: "POST" });
}
