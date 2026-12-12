import type { Check } from "../api";
import type { components, paths } from "../generated/schema";

export type ReviewResponse =
  paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];
export type CheckReview = components["schemas"]["CheckReview"];
export type ReviewRole = CheckReview["role"];
export type ReviewDisposition = components["schemas"]["ReviewDisposition"];
export type RecordedDisposition = components["schemas"]["RecordedDisposition"];
export type DispositionRevision = components["schemas"]["DispositionRevision"];
export type FollowUpStatus = components["schemas"]["FollowUpStatus"];
export type ReviewFollowUp = components["schemas"]["ReviewFollowUp"];
export type FollowUpResponse = components["schemas"]["FollowUpResponse"];
export type EngagementFollowUpStatus = components["schemas"]["EngagementFollowUpStatus"];
export type EngagementCheckFollowUp = components["schemas"]["EngagementCheckFollowUp"];
export type EngagementCheckDisposition = components["schemas"]["EngagementCheckDisposition"];
export type EngagementCheckReview = components["schemas"]["EngagementCheckReview"];
export type ReplayAcknowledgement = components["schemas"]["ReplayAcknowledgement"];
export type RawReceipt =
  paths["/api/checks/{id}/review/revisions/{digest}"]["get"]["responses"][200]["content"]["application/json"];

export type ReviewedEvidenceReceipt = Omit<RawReceipt, "evidence"> & {
  evidence: Check;
};

export type ParsedMutationResult =
  | { kind: "updated"; response: ReviewResponse }
  | { kind: "acknowledged"; acknowledgement: ReplayAcknowledgement };

export type RecordDispositionRequest =
  paths["/api/checks/{id}/review/disposition"]["post"]["requestBody"]["content"]["application/json"];
export type CreateFollowUpRequest =
  paths["/api/checks/{id}/review/follow-ups"]["post"]["requestBody"]["content"]["application/json"];
export type FollowUpResponseRequest =
  paths["/api/checks/{id}/review/follow-ups/{followUpId}/responses"]["post"]["requestBody"]["content"]["application/json"];
export type ResolveFollowUpRequest =
  paths["/api/checks/{id}/review/follow-ups/{followUpId}/resolve"]["post"]["requestBody"]["content"]["application/json"];

export type ReviewNotFoundScope =
  | { kind: "review" }
  | { kind: "snapshot"; digest: string };

export type ConfirmedReview404 = ReviewNotFoundScope & {
  navRevision: number;
};

export type WriteOutcome = "applied" | "committed_refresh_failed" | "failed";

export type ReviewLoadState =
  | { kind: "loading" }
  | { kind: "ready"; review: ReviewResponse; loadedAt: string; refreshError?: string }
  | { kind: "unavailable" }
  | { kind: "forbidden" }
  | { kind: "error"; acknowledgedBeforeError?: boolean };

export type SnapshotState =
  | { kind: "loading"; digest: string }
  | { kind: "ready"; receipt: ReviewedEvidenceReceipt }
  | { kind: "error"; digest: string; message: string };

export type ActionFeedback =
  | {
      kind: "conflict";
      message: string;
      refreshEvidence?: boolean;
    }
  | { kind: "error"; message: string }
  | { kind: "info"; message: string };

export type RequestTracker = {
  id: string;
  attempts: number;
};

export type FollowUpTargetDisplay =
  | { kind: "check_wide" }
  | { kind: "observation_id"; observationId: string }
  | { kind: "observation_labeled"; observationId: string; label: string };
