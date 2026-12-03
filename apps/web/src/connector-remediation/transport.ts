import { isRecord, type WorkspaceAccess } from "../api";
import {
  defaultLookupTimeoutMs,
  defaultMutationTimeoutMs,
  readErrorCode,
  RemediationApiError,
  withRequestTimeout,
} from "../remediation/transport";
import type { PersonRecord } from "../ui/Person";

export type RemediationSourceKind =
  | "github_scheduled_check"
  | "connector_check"
  | "prowler_finding"
  | "external_finding"
  | "review_disposition";

export type RemediationHistoryEntry = {
  kind: "assigned" | "verified";
  actor: PersonRecord | null;
  owner: PersonRecord | null;
  recordedAt: string;
};

/** One remediation task of a subject (for a connector check: provider, rule and target), never of one run. */
export type RemediationTask = {
  id: string;
  sourceKind: RemediationSourceKind;
  sourceId: string;
  checkId: string | null;
  title: string;
  targetName: string | null;
  provider: string | null;
  failedAt: string;
  owner: PersonRecord | null;
  unowned: boolean;
  dueOn: string | null;
  overdue: boolean;
  status: "open" | "verified";
  closedBy: "run" | "evidence" | null;
  proofCheckId: string | null;
  proofCheckedAt: string | null;
  fixDocument: { id: string; version: number; title: string } | null;
  verifiedAt: string | null;
  verifiedBy: PersonRecord | null;
  history: RemediationHistoryEntry[];
};

const tasksPath = "/api/remediations";

async function json(response: Response): Promise<unknown> {
  if (!response.ok) throw new RemediationApiError(response.status, await readErrorCode(response));
  return response.json();
}

function isPerson(value: unknown): value is PersonRecord {
  return isRecord(value) && typeof value.id === "string" && typeof value.displayName === "string"
    && typeof value.active === "boolean";
}

function isOptionalPerson(value: unknown): value is PersonRecord | null | undefined {
  return value == null || isPerson(value);
}

function isHistoryEntry(value: unknown): value is RemediationHistoryEntry {
  return isRecord(value) && (value.kind === "assigned" || value.kind === "verified")
    && isOptionalPerson(value.actor) && isOptionalPerson(value.owner) && typeof value.recordedAt === "string";
}

function decodeTask(value: unknown): RemediationTask {
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.sourceKind !== "string"
    || typeof value.sourceId !== "string" || (value.status !== "open" && value.status !== "verified")
    || typeof value.unowned !== "boolean" || typeof value.failedAt !== "string" || !isOptionalPerson(value.owner)
    || !isOptionalPerson(value.verifiedBy) || (value.history != null && !Array.isArray(value.history))) {
    throw new RemediationApiError(500);
  }
  const history = (value.history ?? []) as unknown[];
  if (!history.every(isHistoryEntry)) throw new RemediationApiError(500);
  const text = (field: unknown) => (typeof field === "string" ? field : null);
  return {
    id: value.id,
    sourceKind: value.sourceKind as RemediationSourceKind,
    sourceId: value.sourceId,
    checkId: text(value.checkId),
    title: text(value.title) ?? "",
    targetName: text(value.targetName),
    provider: text(value.provider),
    failedAt: value.failedAt,
    owner: value.owner ?? null,
    unowned: value.unowned,
    dueOn: text(value.dueOn),
    overdue: value.overdue === true,
    status: value.status,
    closedBy: value.closedBy === "run" || value.closedBy === "evidence" ? value.closedBy : null,
    proofCheckId: text(value.proofCheckId),
    proofCheckedAt: text(value.proofCheckedAt),
    fixDocument: isRecord(value.fixDocument) && typeof value.fixDocument.id === "string"
      ? value.fixDocument as RemediationTask["fixDocument"] : null,
    verifiedAt: text(value.verifiedAt),
    verifiedBy: value.verifiedBy ?? null,
    history,
  };
}

/**
 * The tasks of a check's subject: the open task first, then closed ones, newest first. A later
 * failing run of the same rule and target shows the same task as the run it was assigned on.
 */
export async function loadCheckTasks(checkId: string, signal?: AbortSignal): Promise<RemediationTask[]> {
  return withRequestTimeout(signal, defaultLookupTimeoutMs, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${tasksPath}?${new URLSearchParams({ checkId })}`, {
      signal: fetchSignal, cache: "no-store",
    }));
    if (!isRecord(body) || !Array.isArray(body.tasks)) throw new RemediationApiError(500);
    return body.tasks.map(decodeTask);
  });
}

/**
 * Assigns or reassigns the open task of the check's subject. Reassigning sends the task's own
 * due date, which the server keeps fixed.
 */
export function assignTask(
  access: WorkspaceAccess,
  input: { requestId: string; sourceKind: RemediationSourceKind; sourceId: string; ownerMemberId: string; dueOn: string },
  signal?: AbortSignal,
): Promise<RemediationTask> {
  return withRequestTimeout(signal, defaultMutationTimeoutMs, undefined, async (fetchSignal) => {
    const body = await json(await fetch(tasksPath, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
      signal: fetchSignal,
    }));
    return decodeTask(body);
  });
}
