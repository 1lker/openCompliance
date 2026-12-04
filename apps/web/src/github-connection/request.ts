import { isRecord } from "../api";
import { ControlApiError } from "../controls/transport";

/** One GitHub connector request: JSON in, JSON out, and a refusal carries its status and error code. */
export async function connectorRequest(path: string, options: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  if (!response.ok) {
    const body: unknown = await response.json().catch(() => undefined);
    throw new ControlApiError(response.status, isRecord(body) && typeof body.error === "string" ? body.error : undefined);
  }
  return response.json();
}
