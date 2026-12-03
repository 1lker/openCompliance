import type { BadgeVariant } from "@astryxdesign/core/Badge";
import type { IconName } from "@astryxdesign/core/Icon";
import type { SelectorOptionData } from "@astryxdesign/core/Selector";
import type { Observation, WorkspaceAccess } from "../api";
import { createReviewRequestId } from "./transport";
import {
  ReviewApiError,
  type ActionFeedback,
  type FollowUpStatus,
  type FollowUpTargetDisplay,
  type RecordedDisposition,
  type RequestTracker,
  type ReviewDisposition,
  type ReviewedEvidenceReceipt,
  type ReviewFollowUp,
} from "./types";

export const dispositionSpecs: Record<
  ReviewDisposition,
  { label: string; icon: IconName; variant: BadgeVariant }
> = {
  pending_review: { label: "Pending review", icon: "clock", variant: "neutral" },
  accepted: { label: "Accepted", icon: "checkDouble", variant: "green" },
  follow_up_requested: { label: "Follow-up requested", icon: "info", variant: "blue" },
  exception_noted: { label: "Exception noted", icon: "warning", variant: "purple" },
};

export const followUpSpecs: Record<
  FollowUpStatus,
  { label: string; icon: IconName; variant: BadgeVariant }
> = {
  open: { label: "Open", icon: "clock", variant: "orange" },
  responded: { label: "Responded", icon: "info", variant: "blue" },
  resolved: { label: "Resolved", icon: "check", variant: "neutral" },
  superseded: { label: "Superseded", icon: "stop", variant: "neutral" },
};

export const dispositionChoices: ReadonlyArray<{
  value: RecordedDisposition;
  label: string;
  description: string;
}> = [
  {
    value: "accepted",
    label: "Accepted",
    description: "Evidence supports the control for this revision.",
  },
  {
    value: "follow_up_requested",
    label: "Follow-up requested",
    description: "Additional clarification or supporting reference is needed before acceptance.",
  },
  {
    value: "exception_noted",
    label: "Exception noted",
    description: "Reviewed with a documented exception explained in the rationale.",
  },
];

export const wholeCheckScope = "__whole_check__";

export function sameSession(current: WorkspaceAccess, next: WorkspaceAccess): boolean {
  return current.workspaceId === next.workspaceId
    && current.memberId === next.memberId
    && current.role === next.role;
}

export function nextAttempt(ref: { current: RequestTracker | undefined }): RequestTracker {
  if (!ref.current) {
    ref.current = { id: createReviewRequestId(), attempts: 1 };
  } else {
    ref.current = { id: ref.current.id, attempts: ref.current.attempts + 1 };
  }
  return ref.current;
}

export function describeWriteError(error: unknown, fallback: string): ActionFeedback {
  if (error instanceof ReviewApiError) {
    if (error.status === 409 && error.code === "revision_changed") {
      return {
        kind: "conflict",
        message: "The check evidence changed since this review was loaded. Reload the latest revision before saving.",
        currentRevisionDigest: error.currentRevisionDigest,
        refreshEvidence: true,
      };
    }
    if (error.status === 409 && error.code === "follow_up_resolved") {
      return {
        kind: "conflict",
        message: "This follow-up request is already resolved. Reload to view the latest review state.",
      };
    }
    if (error.status === 409 && error.code === "idempotency_conflict") {
      return {
        kind: "conflict",
        message: "A previous submission already used this request identifier with different input. Reload the latest review before trying again.",
      };
    }
    if (error.status === 409 && error.code === "review_history_limit") {
      return {
        kind: "conflict",
        message: "This check reached the maximum review history limit (200 entries). Existing open follow-up requests can still be resolved.",
      };
    }
    if (error.status === 403 && error.code === "reviewer_role_required") {
      return {
        kind: "error",
        message: "Only an assigned independent reviewer can perform this action.",
      };
    }
    if (error.status === 403 && error.code === "operator_role_required") {
      return {
        kind: "error",
        message: "Only a workspace operator can post a follow-up response.",
      };
    }
    if (error.status === 403 && error.code === "session_changed") {
      return {
        kind: "error",
        message: "Your active workspace session changed. Reload to verify your access.",
      };
    }
    if (error.status === 403) {
      return {
        kind: "error",
        message: "Your current session does not have permission to save this review update.",
      };
    }
    if (error.status === 404) {
      return {
        kind: "error",
        message: "This check review record is no longer available in your workspace scope.",
      };
    }
    if (error.status === 400 && error.code === "invalid_source_reference") {
      return {
        kind: "error",
        message: "Source reference must be an HTTPS URL (without credentials) or a plain ticket/artifact identifier.",
      };
    }
    if (error.status === 400 && error.code === "invalid_observation") {
      return {
        kind: "error",
        message: "The selected observation does not belong to this check.",
      };
    }
    if (error.status === 400) {
      return {
        kind: "error",
        message: "Review input was rejected. Check required fields and try again.",
      };
    }
  }
  return { kind: "error", message: fallback };
}

export function resolveFollowUpTarget(
  followUp: ReviewFollowUp,
  currentDigest: string,
  currentObservations: Observation[],
  historicalReceipt?: ReviewedEvidenceReceipt,
): FollowUpTargetDisplay {
  if (followUp.observationId === null || followUp.observationId === undefined) {
    return { kind: "check_wide" };
  }
  const sourceObservations = followUp.evidenceRevisionDigest === currentDigest
    ? currentObservations
    : historicalReceipt?.evidence.observations;
  const label = sourceObservations?.find((entry) => entry.id === followUp.observationId)?.label.trim();
  if (label) {
    return { kind: "observation_labeled", observationId: followUp.observationId, label };
  }
  return { kind: "observation_id", observationId: followUp.observationId };
}

export function buildObservationOptions(observations: Observation[]): SelectorOptionData[] {
  return [
    { value: wholeCheckScope, label: "Whole check (all observations)" },
    ...observations.map((observation) => ({
      value: observation.id,
      label: observation.label,
      description: observation.source,
    })),
  ];
}

export function countActiveFollowUps(followUps: ReviewFollowUp[]): number {
  return followUps.filter((item) => item.status === "open" || item.status === "responded").length;
}

export function safeExternalReferenceHref(reference: string): string | undefined {
  try {
    const parsed = new URL(reference);
    if (
      parsed.protocol === "https:"
      && parsed.hostname.length > 0
      && parsed.username === ""
      && parsed.password === ""
    ) {
      return parsed.toString();
    }
    return undefined;
  } catch {
    return undefined;
  }
}
