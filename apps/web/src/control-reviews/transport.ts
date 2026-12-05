import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import { isPersonOf } from "../people/personRecord";

export type ControlReview = components["schemas"]["ControlReview"];
export type ControlReviewSchedule = components["schemas"]["ControlReviewSchedule"];
export type ControlReviewOutcome = components["schemas"]["ControlReviewOutcome"];
export type ControlReviewPage = components["schemas"]["ControlReviewPage"];
type RecordControlReview = components["schemas"]["RecordControlReview"];
/** A review as the form sends it; the session fills in who is recording it. */
export type ReviewRequest = Omit<RecordControlReview, "workspaceId" | "memberId">;

export const reviewOutcomes: readonly ControlReviewOutcome[] = ["confirmed_unchanged", "changed", "not_applicable", "needs_work"];

const reviewsPath = (controlId: string) => `/api/controls/${encodeURIComponent(controlId)}/reviews`;
const intervalPath = (controlId: string) => `/api/controls/${encodeURIComponent(controlId)}/review-interval`;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPositiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function isSchedule(value: unknown): value is ControlReviewSchedule {
  return isRecord(value) && (value.dueOn === null || isControlDate(value.dueOn)) && isPositiveInteger(value.revision)
    && (value.intervalMonths === null || isPositiveInteger(value.intervalMonths)) && isPositiveInteger(value.intervalMonthsMax)
    && (value.state === null || value.state === "due_soon" || value.state === "due" || value.state === "overdue");
}

function isReview(value: unknown): value is ControlReview {
  return isRecord(value) && typeof value.id === "string" && isPositiveInteger(value.revision)
    && (reviewOutcomes as readonly unknown[]).includes(value.outcome) && typeof value.note === "string"
    && typeof value.reviewedAt === "string" && Number.isFinite(Date.parse(value.reviewedAt))
    && isRecord(value.reviewedBy) && isPersonOf(value.reviewedBy, typeof value.reviewedBy.id === "string" ? value.reviewedBy.id : null)
    && (value.resultRevision === null || isPositiveInteger(value.resultRevision))
    && (value.remediationTaskId === null || typeof value.remediationTaskId === "string");
}

export async function listControlReviews(
  access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal,
): Promise<ControlReviewPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const { payload } = await requestControlResponse(`${reviewsPath(controlId)}${query}`, access, { signal });
  if (!isSchedule(payload.schedule) || !Array.isArray(payload.reviews) || !payload.reviews.every(isReview)
    || (payload.nextBefore !== null && typeof payload.nextBefore !== "string")) {
    throw new ControlScopeError();
  }
  return payload as ControlReviewPage;
}

export async function recordControlReview(
  access: WorkspaceAccess, controlId: string, review: ReviewRequest, signal: AbortSignal,
): Promise<{ status: number; review: ControlReview; schedule: ControlReviewSchedule }> {
  const body: RecordControlReview = { ...review, workspaceId: access.workspaceId, memberId: access.memberId };
  const { payload, status } = await requestControlResponse(reviewsPath(controlId), access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (!isReview(payload.review) || !isSchedule(payload.schedule)) throw new ControlScopeError();
  return { status, review: payload.review, schedule: payload.schedule };
}

export async function setControlReviewInterval(
  access: WorkspaceAccess, controlId: string, intervalMonths: number | null, signal: AbortSignal,
): Promise<ControlReviewSchedule> {
  const body = { workspaceId: access.workspaceId, memberId: access.memberId, intervalMonths };
  const { payload } = await requestControlResponse(intervalPath(controlId), access, {
    method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (!isSchedule(payload.schedule)) throw new ControlScopeError();
  return payload.schedule;
}
