import { useMutation, useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ApiError, readApiError } from "../shared/apiError";
import { sessionScopeKey } from "../shared/access";
import { isRecord } from "../shared/decoders";
import { STALE_TIME } from "../shared/queryTiming";

const PATH = "/api/invitations/email";

export const invitationEmailKeys = {
  available: (access: WorkspaceAccess) => ["invitation-email", ...sessionScopeKey(access)] as const,
};

async function loadAvailable(signal: AbortSignal): Promise<boolean> {
  const response = await fetch(PATH, { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  const body: unknown = await response.json();
  if (!isRecord(body) || typeof body.available !== "boolean") throw new Error("Invalid invitation email state");
  return body.available;
}

export async function sendInvitationEmail(code: string): Promise<void> {
  const response = await fetch(PATH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  });
  if (!response.ok) throw await readApiError(response);
}

/** Whether the server can email the link; false until it says so, and when it cannot be asked. */
export function useInvitationEmailAvailable(access: WorkspaceAccess | undefined, wanted = true): boolean {
  const query = useQuery({
    queryKey: access ? invitationEmailKeys.available(access) : ["invitation-email", "signed-out"],
    queryFn: ({ signal }) => loadAvailable(signal),
    enabled: Boolean(access) && wanted,
    staleTime: STALE_TIME.never,
  });
  return query.data === true;
}

export function useSendInvitationEmail() {
  // The code is a one-time secret: nothing keeps it once the dialog is gone.
  return useMutation({ mutationFn: sendInvitationEmail, gcTime: 0 });
}

/** The same for a bulk invitation, whose result offers the link to copy but no way to send the email again. */
export function bulkInvitationEmailFailureKey(error: unknown): string {
  const key = invitationEmailFailureKey(error);
  if (key === "members.email.refused") return "members.email.refusedInBulk";
  return key === "members.email.failed" ? "members.email.failedInBulk" : key;
}

/** What the dialog says when the email could not be sent; the link stays there to copy. */
export function invitationEmailFailureKey(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "member_email_missing") return "members.email.missing";
    if (error.code === "notifications_not_configured") return "members.email.unavailable";
    if (error.code === "collection_paused") return "members.email.paused";
    if (error.status === 404) return "members.email.expired";
    if (error.status === 502) return "members.email.refused";
  }
  return "members.email.failed";
}
