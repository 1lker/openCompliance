import type { WorkspaceAccess } from "../api";
import { loadCheckReview } from "../auditor-review/transport";
import type { components } from "../generated/schema";
import { ApiError, readApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";

export type CheckDraftState = components["schemas"]["CheckDraftState"];
export type CheckDraft = components["schemas"]["CheckDraft"];
export type CitedSource = components["schemas"]["CitedSource"];
export type DraftEvent = components["schemas"]["DraftEvent"];
export type DraftDecision = components["schemas"]["DraftDecision"];

function draftsPath(checkId: string) {
  return `/api/checks/${encodeURIComponent(checkId)}/drafts`;
}

async function decode(response: Response): Promise<CheckDraftState> {
  if (!response.ok) {
    throw await readApiError(response);
  }
  const body: unknown = await response.json();
  if (!isRecord(body) || (body.drafting !== "available" && body.drafting !== "not_configured") || !("draft" in body)
    || !Array.isArray(body.earlier)) {
    throw new ApiError(500);
  }
  return body as CheckDraftState;
}

export async function loadCheckDraft(checkId: string, signal?: AbortSignal): Promise<CheckDraftState> {
  return decode(await fetch(draftsPath(checkId), { signal, cache: "no-store" }));
}

/** Binds the draft to the revision on screen; without one, to the revision the review reports now. */
export async function generateCheckDraft(
  access: WorkspaceAccess,
  checkId: string,
  requestId: string,
  evidenceRevisionDigest: string | undefined,
  signal?: AbortSignal,
): Promise<CheckDraftState> {
  const revision = evidenceRevisionDigest ?? (await loadCheckReview(checkId, signal)).evidenceRevisionDigest;
  const response = await fetch(draftsPath(checkId), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      requestId,
      evidenceRevisionDigest: revision,
    } satisfies components["schemas"]["GenerateCheckDraft"]),
    signal,
  });
  return decode(response);
}

export async function decideCheckDraft(
  access: WorkspaceAccess,
  checkId: string,
  draft: CheckDraft,
  decision: DraftDecision,
  text: string | undefined,
  requestId: string,
  signal?: AbortSignal,
): Promise<CheckDraftState> {
  const response = await fetch(`${draftsPath(checkId)}/${encodeURIComponent(draft.id)}/decisions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      requestId,
      version: draft.version,
      decision,
      text: text ?? null,
    } satisfies components["schemas"]["DecideCheckDraft"]),
    signal,
  });
  return decode(response);
}
