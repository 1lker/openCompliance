import { isRecord, type WorkspaceAccess } from "../api";
import { ApiError, readApiError } from "../shared/apiError";
import { sameMemberScope } from "../shared/access";
import { ControlScopeError } from "./transport";

/** What an owner batch of a register that answers only IDs changed and left as it was. */
export type OwnerBatchOutcome<Reason extends string> = {
  access: WorkspaceAccess;
  updated: { id: string }[];
  skipped: { id: string; reason: Reason }[];
};

type RecordBatch<Reason extends string> = {
  path: string;
  idsField: string;
  reasons: readonly Reason[];
  access: WorkspaceAccess;
  ids: readonly string[];
  requestId: string;
  signal: AbortSignal;
};

/** Sends one owner batch, as `postRecordBatch` does. */
export function postOwnerBatch<Reason extends string>(
  { ownerMemberId, ...batch }: RecordBatch<Reason> & { ownerMemberId: string },
): Promise<OwnerBatchOutcome<Reason>> {
  return postRecordBatch({ ...batch, change: { ownerMemberId } });
}

/**
 * Sends one batch (`POST <path>` with the record IDs under `idsField` and what each record gets under `change`) and
 * reads its answer: every ID it names must be one that was sent, once, and the answer must be for the member who sent it.
 */
export async function postRecordBatch<Reason extends string>({
  path,
  idsField,
  reasons,
  access,
  ids,
  change,
  requestId,
  signal,
}: RecordBatch<Reason> & { change: Readonly<Record<string, string>> }): Promise<OwnerBatchOutcome<Reason>> {
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(path, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      requestId,
      [idsField]: [...ids],
      ...change,
    }),
    signal,
  });
  if (!response.ok) throw await readApiError(response);
  if (response.status !== 200 && response.status !== 201) throw new ApiError(500);
  return decodeOwnerBatch(await response.json(), access, ids, reasons);
}

export function decodeOwnerBatch<Reason extends string>(
  payload: unknown,
  access: WorkspaceAccess,
  sentIds: readonly string[],
  reasons: readonly Reason[],
): OwnerBatchOutcome<Reason> {
  if (
    !isRecord(payload)
    || !isRecord(payload.access)
    || typeof payload.access.workspaceId !== "string"
    || typeof payload.access.memberId !== "string"
    || payload.access.role !== "operator"
    || !sameMemberScope(
      { workspaceId: payload.access.workspaceId, memberId: payload.access.memberId, role: "operator" },
      access,
    )
  ) {
    throw new ControlScopeError();
  }
  const { updated, skipped } = payload;
  if (!Array.isArray(updated) || !Array.isArray(skipped)) throw new Error("Invalid owner batch answer");
  const known = new Set(sentIds);
  const seen = new Set<string>();
  const sentId = (value: unknown): string => {
    if (!isRecord(value) || typeof value.id !== "string" || !known.has(value.id) || seen.has(value.id)) {
      throw new Error("Invalid owner batch answer");
    }
    seen.add(value.id);
    return value.id;
  };
  const isReason = (value: unknown): value is Reason => typeof value === "string" && (reasons as readonly string[]).includes(value);
  return {
    access,
    updated: updated.map((item: unknown) => ({ id: sentId(item) })),
    skipped: skipped.map((item: unknown) => {
      const id = sentId(item);
      const reason = isRecord(item) ? item.reason : undefined;
      if (!isReason(reason)) throw new Error("Invalid owner batch answer");
      return { id, reason };
    }),
  };
}
