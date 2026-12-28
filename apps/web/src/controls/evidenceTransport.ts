import { isCheckStatus, isOptionalSelfReported, type SelfReportedSource, type WorkspaceAccess } from "../api";
import { loadCheckReview, loadReviewedEvidenceRevision, reviewMatchesAccess } from "../auditor-review/transport";
import type { ReviewedEvidenceReceipt } from "../auditor-review/types";
import type { components } from "../generated/schema";
import { i18n } from "../i18n";
import { isPersonOf } from "../people/personRecord";
import { ApiError } from "../shared/apiError";
import { isPositiveSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import { ControlScopeError, requestControlPayload } from "./transport";

export type EvidenceLink = components["schemas"]["EvidenceLink"];
export type CheckSummary = components["schemas"]["CheckSummary"];
export type CheckCursor = components["schemas"]["CheckCursor"];
export type EvidencePreview = CheckSummary & {
  digest: string;
  selfReported?: SelfReportedSource;
  source?: ReviewedEvidenceReceipt["evidence"]["source"];
};
export type PinnedEvidenceReceipt = ReviewedEvidenceReceipt;

export class PinnedEvidenceIntegrityError extends Error {
  constructor(message = "Pinned evidence receipt integrity check failed") {
    super(message);
    this.name = "PinnedEvidenceIntegrityError";
  }
}

const digestPattern = /^sha256:[a-f0-9]{64}$/;

function id(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && !value.includes("\0");
}

function evidenceLinkId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]*$/.test(value);
}

function isOptionalNewerResult(value: unknown): value is components["schemas"]["NewerResult"] | undefined {
  return value === undefined || (isRecord(value) && isCheckStatus(value.result) && isTimestamp(value.checkedAt)
    && typeof value.replacesPass === "boolean");
}

function isOptionalCountedResult(value: unknown): value is components["schemas"]["CountedResult"] | undefined {
  return value === undefined || (isRecord(value) && isCheckStatus(value.result) && isTimestamp(value.checkedAt)
    && isCheckStatus(value.runResult));
}

function isCheckSummary(value: unknown): value is CheckSummary {
  return isRecord(value) && id(value.id) && typeof value.title === "string"
    && typeof value.repository === "string" && isTimestamp(value.checkedAt)
    && isCheckStatus(value.status) && isOptionalSelfReported(value.selfReported) && isOptionalNewerResult(value.newerResult);
}

function isLink(value: unknown): value is EvidenceLink {
  return isRecord(value) && evidenceLinkId(value.id) && id(value.checkId) && typeof value.checkTitle === "string"
    && isPositiveSafeInteger(value.controlRevision) && isTimestamp(value.checkedAt) && isTimestamp(value.linkedAt)
    && typeof value.evidenceRevisionDigest === "string" && digestPattern.test(value.evidenceRevisionDigest)
    && isCheckStatus(value.result) && id(value.linkedByMemberId)
    && isPersonOf(value.linkedBy, value.linkedByMemberId) && isOptionalSelfReported(value.selfReported)
    && isOptionalNewerResult(value.newerResult) && isOptionalCountedResult(value.counted);
}

function evidencePath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/evidence-links`;
}

export async function listEvidence(access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal) {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const payload = await requestControlPayload(evidencePath(controlId) + query, access, { signal });
  const { links, nextBefore } = payload;
  if (!Array.isArray(links) || !links.every(isLink) || (nextBefore !== null && !evidenceLinkId(nextBefore))) {
    throw new Error("Invalid evidence links");
  }
  return { links, nextBefore };
}

function isCheckCursor(value: unknown): value is CheckCursor {
  return isRecord(value) && id(value.id) && isTimestamp(value.checkedAt);
}

export async function listEvidenceChoices(
  access: WorkspaceAccess,
  cursor: CheckCursor | null,
  search: string,
  signal: AbortSignal,
  results?: readonly CheckSummary["status"][],
) {
  const query = new URLSearchParams({ limit: "15", newerResults: "true" });
  if (search) {
    query.set("search", search);
    query.set("language", i18n.language);
  }
  if (results?.length) {
    query.set("result", results.join(","));
  }
  if (cursor) {
    query.set("afterCheckedAt", cursor.checkedAt);
    query.set("afterId", cursor.id);
  }
  const payload = await requestControlPayload(`/api/check-summaries?${query}`, access, { signal });
  const { checks, nextCursor } = payload;
  if (!Array.isArray(checks) || !checks.every(isCheckSummary)
    || (nextCursor !== null && !isCheckCursor(nextCursor))) {
    throw new Error("Invalid evidence choices");
  }
  return { checks, nextCursor };
}

export async function previewEvidence(access: WorkspaceAccess, checkId: string, signal: AbortSignal): Promise<EvidencePreview> {
  const review = await loadCheckReview(checkId, signal);
  if (!reviewMatchesAccess(review, access, checkId)) throw new ControlScopeError();
  const { id, title, repository, checkedAt, status, selfReported, source } = review.evidence;
  return {
    id, title, repository, checkedAt, status, digest: review.evidenceRevisionDigest, ...(selfReported ? { selfReported } : {}),
    ...(source ? { source } : {}),
  };
}

export async function attachEvidence(
  access: WorkspaceAccess, controlId: string, expectedRevision: number, preview: EvidencePreview, signal: AbortSignal,
) {
  const body: components["schemas"]["AttachEvidence"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedRevision,
    checkId: preview.id,
    evidenceRevisionDigest: preview.digest,
  };
  const payload = await requestControlPayload(evidencePath(controlId), access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  const { link } = payload;
  if (!isLink(link) || link.checkId !== preview.id || link.evidenceRevisionDigest !== preview.digest
    || link.controlRevision !== expectedRevision) throw new ControlScopeError();
}

export async function loadPinnedEvidenceReceipt(
  access: WorkspaceAccess,
  link: EvidenceLink,
  signal: AbortSignal,
): Promise<PinnedEvidenceReceipt> {
  if (access.role !== "operator" || !id(access.workspaceId) || access.workspaceId === "demo" || !id(access.memberId)) {
    throw new ControlScopeError();
  }
  if (!isLink(link)) {
    throw new PinnedEvidenceIntegrityError();
  }
  let receipt: ReviewedEvidenceReceipt;
  try {
    receipt = await loadReviewedEvidenceRevision(
      link.checkId,
      link.evidenceRevisionDigest,
      signal,
      access.workspaceId,
    );
  } catch (failure) {
    if (signal.aborted) throw failure;
    if (failure instanceof ApiError) {
      if (failure.code === "receipt_digest_mismatch" || failure.code === "invalid_observation") {
        throw new PinnedEvidenceIntegrityError();
      }
      throw failure;
    }
    if (failure instanceof SyntaxError || (failure instanceof Error && failure.message.startsWith("Invalid "))) {
      throw new PinnedEvidenceIntegrityError();
    }
    throw failure;
  }
  if (
    receipt.evidenceRevisionDigest !== link.evidenceRevisionDigest
    || receipt.evidence.id !== link.checkId
    || receipt.evidence.title !== link.checkTitle
    || receipt.evidence.status !== link.result
    || receipt.evidence.checkedAt !== link.checkedAt
  ) {
    throw new PinnedEvidenceIntegrityError();
  }
  return receipt;
}
