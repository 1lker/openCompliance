import type { paths } from "./generated/schema";

type ChecksResponse =
  paths["/api/checks"]["get"]["responses"][200]["content"]["application/json"];

export type Evidence = ChecksResponse;
export type WorkspaceAccess = NonNullable<ChecksResponse["access"]>;
export type Check = ChecksResponse["checks"][number];
export type CheckStatus = Check["status"];
export type Observation = Check["observations"][number];

export class ApiError extends Error {
  constructor(readonly status: number) {
    super(`Evidence request failed (HTTP ${status})`);
    this.name = "ApiError";
  }
}

export async function loadChecks(signal?: AbortSignal): Promise<Evidence> {
  const response = await fetch("/api/checks", { signal, cache: "no-store" });
  if (!response.ok) {
    throw new ApiError(response.status);
  }

  return await response.json() as Evidence;
}

export async function changeSession(code?: string): Promise<void> {
  const response = await fetch("/api/session", code === undefined
    ? { method: "DELETE" }
    : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
  if (!response.ok) throw new ApiError(response.status);
}

export async function exportCheck(id: string): Promise<Blob> {
  const response = await fetch(`/api/checks/${encodeURIComponent(id)}/export`, { method: "POST" });
  if (!response.ok) throw new ApiError(response.status);
  return response.blob();
}

export async function loadSession(signal?: AbortSignal): Promise<WorkspaceAccess> {
  const response = await fetch("/api/session", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  return await response.json() as WorkspaceAccess;
}
