import { translate } from "../i18n/auditEngagements";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { translate as adminText } from "../i18n/workspaceAdmin";
import { reissueCode, type MemberChange } from "../members/transport";
import { memberRefusalKeys } from "../members/useMembers";
import { apiErrorCode, isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { changeEngagement, inviteReviewer, removeReviewer } from "./teamTransport";
import { EngagementApiError, type AuditEngagement, type InvitedPerson, type InvitedReviewer } from "./types";

export type TeamCommand = "release" | "complete" | "reopen" | "access";

function refusals(): Record<string, string> {
  return {
    engagement_completed: translate("thisEngagementIsCompletedReopenItBeforeChangingIt"),
    lead_reviewer_required: translate("onlyTheLeadReviewerOrAnOperatorCanComplete"),
    reason_required: translate("enterTheReason"),
    access_window_too_long: translate("thisEndDateIsPastTheLongestAccessThis"),
    request_id_reused: translate("thisRequestConflictsWithOneAlreadySavedReviewThe"),
    member_exists: translate("thisPersonIsAlreadyAMemberOfThisWorkspace"),
    identity_linked: translate("thisIdentityIsAlreadyLinkedToAnotherMember"),
  };
}

function refusalMessage(failure: unknown, fallback: string) {
  const known = failure instanceof EngagementApiError && failure.code ? refusals()[failure.code] : undefined;
  if (known) return known;
  if (failure instanceof EngagementApiError && failure.status === 409) return translate("theEngagementChangedSinceYouOpenedItItNow");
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
      translate("couldNotSaveThisChangeTryAgain"));
    if (updated) onChanged(updated);
    return Boolean(updated);
  }, [access, engagementId, onChanged, run]);

  const invite = useCallback(async (input: { requestId: string; lead: boolean; person: InvitedPerson }):
    Promise<InvitedReviewer | undefined> => {
    const invited = await run((signal) => inviteReviewer(access, engagementId, input, signal),
      translate("couldNotInviteThisReviewerTryAgain"));
    if (invited) onChanged();
    return invited;
  }, [access, engagementId, onChanged, run]);

  const remove = useCallback(async (memberId: string) => {
    const removed = await run((signal) => removeReviewer(access, engagementId, memberId, signal),
      translate("couldNotRemoveThisReviewerTryAgain"));
    if (removed) onChanged();
    return Boolean(removed);
  }, [access, engagementId, onChanged, run]);

  /** A new one-time sign-in link for a reviewer, or why there is none. Nothing when the page left or the session ended. */
  const newSignInLink = useCallback(async (memberId: string): Promise<MemberChange | { refused: string } | undefined> => {
    let refused = "";
    const change = await run((signal) => reissueCode(access, memberId, createRequestId("link"), signal).catch((failure: unknown) => {
      const code = apiErrorCode(failure) ?? "";
      refused = code === "example_roster_member"
        ? translate("examplePersonHasNoLink")
        : adminText(memberRefusalKeys[code] ?? "members.issueFailed");
      throw failure;
    }), "");
    setError("");
    if (change) onChanged();
    return change ?? (refused ? { refused } : undefined);
  }, [access, onChanged, run]);

  const clearError = useCallback(() => setError(""), []);

  return { busy, error, clearError, command, invite, remove, newSignInLink };
}
