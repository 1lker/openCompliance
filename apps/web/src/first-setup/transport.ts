import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";

export type FirstSetupInput = {
  setupCode: string;
  workspaceName?: string;
  displayName: string;
  contactEmail?: string;
};

export type FirstAdministrator = {
  signInMethod: "accessCode" | "oidc";
  invitationCode: string;
};

/** Whether the deployment still has no administrator, so the sign-in screen offers setup. */
export async function loadSetupNeeded(signal?: AbortSignal): Promise<boolean> {
  const response = await fetch("/api/setup", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  const body: unknown = await response.json();
  if (!isRecord(body) || typeof body.needed !== "boolean") throw new Error("Invalid setup state");
  return body.needed;
}

/** Creates the first administrator with the setup link's code. */
export async function createFirstAdministrator(input: FirstSetupInput): Promise<FirstAdministrator> {
  const response = await fetch("/api/setup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  if (!response.ok) throw new ApiError(response.status);
  const body: unknown = await response.json();
  if (
    !isRecord(body)
    || (body.signInMethod !== "accessCode" && body.signInMethod !== "oidc")
    || typeof body.invitationCode !== "string"
  ) {
    throw new Error("Invalid setup response");
  }
  return { signInMethod: body.signInMethod, invitationCode: body.invitationCode };
}
