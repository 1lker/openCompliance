import type { paths } from "./generated/schema";

type ChecksResponse =
  paths["/api/checks"]["get"]["responses"][200]["content"]["application/json"];
type ExportRequest =
  paths["/api/checks/{id}/export"]["post"]["requestBody"]["content"]["application/json"];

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

export async function loadAuthentication(signal: AbortSignal): Promise<boolean> {
  const response = await fetch("/api/authentication", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);

  const configuration: unknown = await response.json();
  if (typeof configuration !== "object" || configuration === null
    || !("oidc" in configuration) || typeof configuration.oidc !== "boolean") {
    throw new Error("Invalid authentication configuration");
  }
  return configuration.oidc;
}

export async function changeSession(code?: string): Promise<void> {
  const response = await fetch("/api/session", code === undefined
    ? { method: "DELETE" }
    : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
  if (!response.ok) throw new ApiError(response.status);
}

async function requestCheckDownload(
  id: string,
  workspaceId: string,
  artifact: "export" | "bundle",
  signal?: AbortSignal,
): Promise<Blob> {
  const request: ExportRequest = { workspaceId };
  const response = await fetch(`/api/checks/${encodeURIComponent(id)}/${artifact}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(request),
    signal,
  });
  if (!response.ok) throw new ApiError(response.status);
  return response.blob();
}

export function exportCheck(id: string, workspaceId: string, signal?: AbortSignal): Promise<Blob> {
  return requestCheckDownload(id, workspaceId, "export", signal);
}

export function downloadVerificationBundle(id: string, workspaceId: string, signal: AbortSignal): Promise<Blob> {
  return requestCheckDownload(id, workspaceId, "bundle", signal);
}

export async function loadSession(signal?: AbortSignal): Promise<WorkspaceAccess> {
  const response = await fetch("/api/session", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  return await response.json() as WorkspaceAccess;
}
