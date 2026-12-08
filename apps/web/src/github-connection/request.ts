import { readApiError } from "../shared/apiError";

/** One GitHub connector request: JSON in, JSON out, and a refusal carries its status and error code. */
export async function connectorRequest(path: string, options: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  if (!response.ok) {
    throw await readApiError(response);
  }
  return response.json();
}
