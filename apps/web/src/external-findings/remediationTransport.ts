import { ApiError, isRecord, type WorkspaceAccess } from "../api";
import { declaredContentType, sha256, type Classification } from "../evidence-documents/transport";
import { isProgramRecordId } from "../program-scope/transport";
import type { PersonRecord } from "../ui/Person";
import type { DueDateDefaults, Severity } from "../connector-remediation/transport";

export type FixDocumentRef = {
  id: string;
  version: number;
  title: string;
  uploadedThrough?: string;
};

export type FindingRemediationHistoryKind = "assigned" | "fixed" | "returned" | "verified";

export type FindingRemediationHistoryEntry = {
  kind: FindingRemediationHistoryKind;
  actor: PersonRecord | null;
  owner: PersonRecord | null;
  recordedAt: string;
  severity?: Severity;
  defaultDueOn?: string;
  dueOn?: string;
  dueReason?: string;
  note?: string;
  fixDocument?: FixDocumentRef | null;
};

export type FindingRemediationTask = {
  id: string;
  sourceKind: string;
  sourceId: string;
  title: string;
  failedAt: string;
  owner: PersonRecord | null;
  unowned: boolean;
  severity: Severity | null;
  defaultDueOn: string | null;
  dueOn: string | null;
  dueReason: string | null;
  overdue: boolean;
  status: "open" | "fixed" | "verified";
  closedBy: "run" | "evidence" | "decision" | null;
  fixDocument: FixDocumentRef | null;
  fixedAt: string | null;
  fixedBy: PersonRecord | null;
  selfVerified: boolean;
  fixerMayVerify: boolean;
  verifiedAt: string | null;
  verifiedBy: PersonRecord | null;
  history: FindingRemediationHistoryEntry[];
};

export class FindingRemediationError extends ApiError {
  readonly code?: string;

  constructor(status: number, code?: string) {
    super(status);
    this.name = "FindingRemediationError";
    this.code = code;
  }
}

const TASKS_PATH = "/api/remediations";
const DUE_DATES_PATH = "/api/remediations/due-dates";
const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low"];
const HISTORY_KINDS: readonly FindingRemediationHistoryKind[] = ["assigned", "fixed", "returned", "verified"];
const CLOSED_BY = ["run", "evidence", "decision"] as const;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;

function isSeverity(value: unknown): value is Severity {
  return typeof value === "string" && (SEVERITIES as readonly string[]).includes(value);
}

function isHistoryKind(value: unknown): value is FindingRemediationHistoryKind {
  return typeof value === "string" && (HISTORY_KINDS as readonly string[]).includes(value);
}

function isPerson(value: unknown): value is PersonRecord {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function decodePerson(value: unknown): PersonRecord | null {
  if (value == null) return null;
  if (!isPerson(value)) throw new FindingRemediationError(500);
  return {
    id: value.id,
    displayName: value.displayName,
    ...(value.active !== undefined ? { active: value.active } : {}),
  };
}

function decodeFixDocument(value: unknown): FixDocumentRef | null {
  if (value == null) return null;
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.version !== "number" || typeof value.title !== "string") {
    throw new FindingRemediationError(500);
  }
  const { uploadedThrough } = value;
  if (uploadedThrough !== undefined && (typeof uploadedThrough !== "string" || uploadedThrough.trim() === "")) {
    throw new FindingRemediationError(500);
  }
  return {
    id: value.id,
    version: value.version,
    title: value.title,
    ...(uploadedThrough !== undefined ? { uploadedThrough } : {}),
  };
}

function decodeHistoryEntry(value: unknown): FindingRemediationHistoryEntry {
  if (!isRecord(value) || !isHistoryKind(value.kind) || typeof value.recordedAt !== "string") {
    throw new FindingRemediationError(500);
  }
  if (value.severity !== undefined && !isSeverity(value.severity)) {
    throw new FindingRemediationError(500);
  }
  if (value.note !== undefined && value.note !== null && typeof value.note !== "string") {
    throw new FindingRemediationError(500);
  }
  return {
    kind: value.kind,
    actor: decodePerson(value.actor),
    owner: decodePerson(value.owner),
    recordedAt: value.recordedAt,
    ...(value.severity !== undefined ? { severity: value.severity } : {}),
    ...(typeof value.defaultDueOn === "string" ? { defaultDueOn: value.defaultDueOn } : {}),
    ...(typeof value.dueOn === "string" ? { dueOn: value.dueOn } : {}),
    ...(typeof value.dueReason === "string" ? { dueReason: value.dueReason } : {}),
    ...(typeof value.note === "string" ? { note: value.note } : {}),
    ...(value.fixDocument !== undefined ? { fixDocument: decodeFixDocument(value.fixDocument) } : {}),
  };
}

function decodeTask(value: unknown): FindingRemediationTask {
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || typeof value.sourceKind !== "string"
    || typeof value.sourceId !== "string"
    || (value.status !== "open" && value.status !== "fixed" && value.status !== "verified")
    || typeof value.unowned !== "boolean"
    || typeof value.failedAt !== "string"
    || (value.history != null && !Array.isArray(value.history))
  ) {
    throw new FindingRemediationError(500);
  }
  const text = (field: unknown) => (typeof field === "string" ? field : null);
  const rawHistory = (value.history ?? []) as unknown[];
  return {
    id: value.id,
    sourceKind: value.sourceKind,
    sourceId: value.sourceId,
    title: text(value.title) ?? "",
    failedAt: value.failedAt,
    owner: decodePerson(value.owner),
    unowned: value.unowned,
    severity: isSeverity(value.severity) ? value.severity : null,
    defaultDueOn: text(value.defaultDueOn),
    dueOn: text(value.dueOn),
    dueReason: text(value.dueReason),
    overdue: value.overdue === true,
    status: value.status,
    closedBy: CLOSED_BY.find((item) => item === value.closedBy) ?? null,
    fixDocument: decodeFixDocument(value.fixDocument),
    fixedAt: text(value.fixedAt),
    fixedBy: decodePerson(value.fixedBy),
    selfVerified: value.selfVerified === true,
    fixerMayVerify: value.fixerMayVerify === true,
    verifiedAt: text(value.verifiedAt),
    verifiedBy: decodePerson(value.verifiedBy),
    history: rawHistory.map(decodeHistoryEntry),
  };
}

async function readErrorCode(response: Response): Promise<string | undefined> {
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) return undefined;
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body.error === "string" && body.error.length > 0) {
      return body.error;
    }
  } catch {
    // Ignore non-JSON error payloads.
  }
  return undefined;
}

async function parseJson(response: Response): Promise<unknown> {
  if (!response.ok) {
    throw new FindingRemediationError(response.status, await readErrorCode(response));
  }
  return response.json();
}

/** Load remediation tasks linked to an external finding. Returns null when unavailable (404 / non-JSON). */
export async function loadFindingRemediationTasks(
  findingId: string,
  signal?: AbortSignal,
): Promise<FindingRemediationTask[] | null> {
  const params = new URLSearchParams({ sourceKind: "external_finding", sourceId: findingId });
  const response = await fetch(`${TASKS_PATH}?${params}`, { signal, cache: "no-store" });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw new FindingRemediationError(response.status, await readErrorCode(response));
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) return null;
  const payload: unknown = await response.json();
  if (!isRecord(payload) || !Array.isArray(payload.tasks)) {
    throw new FindingRemediationError(500);
  }
  return payload.tasks.map(decodeTask);
}

/** Load default due dates per severity for assigning a remediation task to an external finding. */
export async function loadFindingDueDates(
  findingId: string,
  signal?: AbortSignal,
): Promise<DueDateDefaults> {
  const params = new URLSearchParams({ sourceKind: "external_finding", sourceId: findingId });
  const payload = await parseJson(await fetch(`${DUE_DATES_PATH}?${params}`, { signal, cache: "no-store" }));
  if (
    !isRecord(payload)
    || typeof payload.discoveredOn !== "string"
    || typeof payload.today !== "string"
    || !ISO_DAY.test(payload.today)
    || !Array.isArray(payload.defaults)
    || !payload.defaults.every(
      (item) => isRecord(item) && isSeverity(item.severity) && typeof item.dueOn === "string" && ISO_DAY.test(item.dueOn),
    )
  ) {
    throw new FindingRemediationError(500);
  }
  return payload as DueDateDefaults;
}

/** Open or reassign the remediation task for an external finding. */
export async function assignFindingRemediation(
  access: WorkspaceAccess,
  input: {
    requestId: string;
    findingId: string;
    ownerMemberId: string;
    severity: Severity;
    dueOn?: string;
    dueReason?: string;
  },
  signal?: AbortSignal,
): Promise<FindingRemediationTask> {
  const { findingId, ...rest } = input;
  const payload = await parseJson(await fetch(TASKS_PATH, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      sourceKind: "external_finding",
      sourceId: findingId,
      ...rest,
    }),
    signal,
  }));
  return decodeTask(payload);
}

/** Upload a fix document and record (or replace) the fix on an external finding's remediation task. */
export async function recordFindingFix(
  access: WorkspaceAccess,
  taskId: string,
  upload: { file: File; title: string; classification: Classification; requestId: string },
  signal?: AbortSignal,
): Promise<FindingRemediationTask> {
  const bytes = await upload.file.arrayBuffer();
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId: upload.requestId,
    title: upload.title,
    classification: upload.classification,
    fileName: upload.file.name,
    sha256: await sha256(bytes),
  });
  const stored = await parseJson(await fetch(`${TASKS_PATH}/${encodeURIComponent(taskId)}/documents?${params}`, {
    method: "POST",
    cache: "no-store",
    headers: { "Content-Type": declaredContentType(upload.file) || "application/octet-stream" },
    body: bytes,
    signal,
  }));
  if (!isRecord(stored) || !isRecord(stored.document) || !isRecord(stored.version)) {
    throw new FindingRemediationError(500);
  }
  const documentId = stored.document.id;
  const documentVersion = stored.version.version;
  if (!isProgramRecordId(documentId) || typeof documentVersion !== "number") {
    throw new FindingRemediationError(500);
  }
  const fixed = await parseJson(await fetch(`${TASKS_PATH}/${encodeURIComponent(taskId)}/fix`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      documentId,
      documentVersion,
    }),
    signal,
  }));
  return decodeTask(fixed);
}

/** Verify the recorded fix for an external finding's remediation task (program management, respecting SoD). */
export async function verifyFindingFix(
  access: WorkspaceAccess,
  taskId: string,
  signal?: AbortSignal,
): Promise<FindingRemediationTask> {
  const payload = await parseJson(await fetch(`${TASKS_PATH}/${encodeURIComponent(taskId)}/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
    signal,
  }));
  return decodeTask(payload);
}

/** Send a recorded fix back to the assignee as open with a required reason (IAN-421). */
export async function sendBackFindingFix(
  access: WorkspaceAccess,
  taskId: string,
  reason: string,
  signal?: AbortSignal,
): Promise<FindingRemediationTask> {
  const payload = await parseJson(await fetch(`${TASKS_PATH}/${encodeURIComponent(taskId)}/send-back`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, reason }),
    signal,
  }));
  return decodeTask(payload);
}
