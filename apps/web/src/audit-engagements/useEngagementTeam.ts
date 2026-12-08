import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { changeEngagement, inviteReviewer, removeReviewer } from "./teamTransport";
import { EngagementApiError, type AuditEngagement, type InvitedPerson, type InvitedReviewer } from "./types";

export type TeamCommand = "release" | "complete" | "reopen" | "access";

const REFUSALS: Record<string, string> = {
  engagement_completed: "This engagement is completed. Reopen it before changing it.",
  lead_reviewer_required: "Only the lead reviewer or an operator can complete this engagement.",
  reason_required: "Enter the reason.",
  access_window_too_long: "This end date is past the longest access this deployment allows.",
  request_id_reused: "This request conflicts with one already saved. Review the details and try again.",
  member_exists: "This person is already a member of this workspace. Choose them from existing reviewers.",
  identity_linked: "This identity is already linked to another member.",
};

function refusalMessage(failure: unknown, fallback: string) {
  const known = failure instanceof EngagementApiError && failure.code ? REFUSALS[failure.code] : undefined;
  if (known) return known;
  if (failure instanceof EngagementApiError && failure.status === 409) return "The engagement changed since you opened it. It now shows its current state.";
  return fallback;
}

/** Runs the audit team commands of one engagement and reports what the server refused. */
export function useEngagementTeam({ access, engagementId, onChanged, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  onChanged: (engagement?: AuditEngagement) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const lifetime = useRef<AbortController | null>(null);
  const busyRef = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [access.memberId, access.workspaceId, engagementId]);

  const run = useCallback(async <T,>(task: (signal: AbortSignal) => Promise<T>, fallback: string): Promise<T | undefined> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return undefined;
    busyRef.current = true;
    setBusy(true);
    setError("");
    try {
      return await task(withRequestTimeout(signal));
    } catch (failure) {
      if (signal.aborted) return undefined;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return undefined;
      }
      if (isNotFoundError(failure) || (failure instanceof EngagementApiError && failure.status === 409)) onChanged();
      setError(refusalMessage(failure, fallback));
      return undefined;
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }, [onAuthFailure, onChanged]);

  const command = useCallback(async (name: TeamCommand, body: { reason?: string; accessEndsOn?: string } = {}) => {
    const updated = await run((signal) => changeEngagement(access, engagementId, name, body, signal),
      "Could not save this change. Try again.");
    if (updated) onChanged(updated);
    return Boolean(updated);
  }, [access, engagementId, onChanged, run]);

  const invite = useCallback(async (input: { requestId: string; lead: boolean; person: InvitedPerson }):
    Promise<InvitedReviewer | undefined> => {
    const invited = await run((signal) => inviteReviewer(access, engagementId, input, signal),
      "Could not invite this reviewer. Try again.");
    if (invited) onChanged();
    return invited;
  }, [access, engagementId, onChanged, run]);

  const remove = useCallback(async (memberId: string) => {
    const removed = await run((signal) => removeReviewer(access, engagementId, memberId, signal),
      "Could not remove this reviewer. Try again.");
    if (removed) onChanged();
    return Boolean(removed);
  }, [access, engagementId, onChanged, run]);

  const clearError = useCallback(() => setError(""), []);

  return { busy, error, clearError, command, invite, remove };
}
