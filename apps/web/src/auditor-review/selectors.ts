import { auditText } from "../i18n/audit-review";
import type { SelectorOptionData } from "@astryxdesign/core/Selector";
import type { Observation } from "../api";
import { sameAccess } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import type {
  ActionFeedback,
  FollowUpTargetDisplay,
  RecordedDisposition,
  RequestTracker,
  ReviewedEvidenceReceipt,
  ReviewFollowUp,
} from "./types";

export const dispositionChoices: ReadonlyArray<{
  value: RecordedDisposition;
  label: string;
  description: string;
}> = [
  {
    value: "accepted",
    get label() { return auditText("accepted"); },
    get description() { return auditText("evidenceSupportsTheControlForThisRevision"); },
  },
  {
    value: "follow_up_requested",
    get label() { return auditText("followUpRequested"); },
    get description() { return auditText("additionalClarificationOrSupportingReferenceIsNeededBefore"); },
  },
  {
    value: "exception_noted",
    get label() { return auditText("exceptionNoted"); },
    get description() { return auditText("reviewedWithADocumentedExceptionExplainedInThe"); },
  },
];

export const wholeCheckScope = "__whole_check__";

/** The same session scope, presets included, as the workspace session compares it. */
export const sameSession = sameAccess;

export function nextAttempt(ref: { current: RequestTracker | undefined }): RequestTracker {
  if (!ref.current) {
    ref.current = { id: createRequestId(), attempts: 1 };
  } else {
    ref.current = { id: ref.current.id, attempts: ref.current.attempts + 1 };
  }
  return ref.current;
}

export function describeWriteError(error: unknown, fallback: string): ActionFeedback {
  if (error instanceof ApiError) {
    if (error.status === 409 && error.code === "revision_changed") {
      return {
        kind: "conflict",
        message: auditText("theCheckEvidenceChangedSinceThisReviewWas"),
        refreshEvidence: true,
      };
    }
    if (error.status === 409 && error.code === "follow_up_resolved") {
      return {
        kind: "conflict",
        message: auditText("thisFollowUpRequestIsAlreadyResolvedReload"),
      };
    }
    if (error.status === 409 && error.code === "idempotency_conflict") {
      return {
        kind: "conflict",
        message: auditText("aPreviousSubmissionAlreadyUsedThisRequestIdentifier"),
      };
    }
    if (error.status === 409 && error.code === "review_history_limit") {
      return {
        kind: "conflict",
        message: auditText("thisCheckReachedTheMaximumReviewHistoryLimit"),
      };
    }
    if (error.status === 403 && error.code === "role_not_allowed") {
      return {
        kind: "error",
        message: auditText("yourRoleCannotMakeThisReviewUpdateIndependent"),
      };
    }
    if (error.status === 403 && error.code === "session_changed") {
      return {
        kind: "error",
        message: auditText("yourActiveWorkspaceSessionChangedReloadToVerify"),
      };
    }
    if (error.status === 403) {
      return {
        kind: "error",
        message: auditText("reviewWriteDenied"),
      };
    }
    if (error.status === 404) {
      return {
        kind: "error",
        message: auditText("thisCheckReviewRecordIsNoLongerAvailable"),
      };
    }
    if (error.status === 400 && error.code === "invalid_source_reference") {
      return {
        kind: "error",
        message: auditText("sourceReferenceMustBeAnHTTPSURLWithout"),
      };
    }
    if (error.status === 400 && error.code === "invalid_observation") {
      return {
        kind: "error",
        message: auditText("theSelectedObservationDoesNotBelongToThis"),
      };
    }
    if (error.status === 400) {
      return {
        kind: "error",
        message: auditText("reviewInputWasRejectedCheckRequiredFieldsAnd"),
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
    { value: wholeCheckScope, label: auditText("wholeCheckAllObservations") },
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
