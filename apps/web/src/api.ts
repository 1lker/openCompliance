import type { paths } from "./generated/schema";

type ChecksResponse =
  paths["/api/checks"]["get"]["responses"][200]["content"]["application/json"];

export type Check = ChecksResponse["checks"][number];
export type CheckStatus = Check["status"];
export type Observation = Check["observations"][number];

export class ApiError extends Error {
  constructor(readonly status: number) {
    super(`Could not load checks (HTTP ${status})`);
    this.name = "ApiError";
  }
}

export async function loadChecks(signal?: AbortSignal): Promise<Check[]> {
  const response = await fetch("/api/checks", { signal, cache: "no-store" });
  if (!response.ok) {
    throw new ApiError(response.status);
  }

  const result = (await response.json()) as ChecksResponse;
  return result.checks;
}
