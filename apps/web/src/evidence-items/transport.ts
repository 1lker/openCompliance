import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import type { ScopePage } from "../program-scope/transport";
import { INTERVAL_LABELS } from "../controls/evidenceType";
import { ControlScopeError, isControlDate, requestControlPayload } from "../controls/transport";
import { isPersonOf } from "../people/personRecord";

export type EvidenceItem = components["schemas"]["EvidenceItem"];
export type EvidenceItemDefinition = components["schemas"]["EvidenceItemDefinition"];
export type EvidenceItemType = components["schemas"]["EvidenceItemType"];
export type EvidenceItemCadence = components["schemas"]["EvidenceItemCadence"];
export type EvidenceItemNeed = components["schemas"]["EvidenceItemNeed"];
export type EvidenceItemStatus = components["schemas"]["EvidenceItemStatus"];
export type EvidenceItemState = components["schemas"]["EvidenceItemState"];
type AddInput = components["schemas"]["AddEvidenceItem"];
type ReviseInput = components["schemas"]["ReviseEvidenceItem"];
type LinkInput = components["schemas"]["LinkItemDocument"];
export type ItemDocumentChoice = Pick<LinkInput, "documentId" | "version" | "evidenceOn">;

export const ITEM_TYPE_LABELS: Record<EvidenceItemType, string> = {
  document: "Document",
  record: "Record kept as work happens",
  recurring: "Recurring evidence",
  automated: "Automated test",
};

export const ITEM_CADENCE_LABELS: Record<EvidenceItemCadence, string> = {
  when_it_happens: "When it happens",
  kept_current: "Kept current",
  continuous: "Continuous",
  periodic: "At an interval you set",
};

export const ITEM_NEED_LABELS: Record<EvidenceItemNeed, string> = {
  required: "Required",
  suggested: "Suggested",
};

/** How often an item's evidence is collected, with the interval once there is one. */
export function cadenceText({ cadence, interval }: Pick<EvidenceItemDefinition, "cadence" | "interval">) {
  if (cadence === "periodic") return interval ? INTERVAL_LABELS[interval] : "Interval not set";
  return ITEM_CADENCE_LABELS[cadence];
}

const recordId = /^[1-9][0-9]*$/;
const states: readonly string[] = ["missing", "current", "due_soon", "stale", "not_applicable"];

function isText(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function oneOf<T extends string>(labels: Record<T, string>, value: unknown): value is T {
  return typeof value === "string" && Object.hasOwn(labels, value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A person as a response names them: an ID with a display name. */
function isPerson(value: unknown) {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

/** Every field of what an item asks for, which items, revisions and library changes all carry. */
function isDefinition(value: Record<string, unknown>) {
  return isText(value.name) && isText(value.description) && isText(value.providingRole)
    && oneOf(ITEM_TYPE_LABELS, value.type) && oneOf(ITEM_CADENCE_LABELS, value.cadence) && oneOf(ITEM_NEED_LABELS, value.need)
    && (value.interval === null || oneOf(INTERVAL_LABELS, value.interval))
    && (value.requiredWhen === null || isText(value.requiredWhen))
    && (value.rule === null || isText(value.rule));
}

function isLinkedDocument(value: unknown) {
  return value === null || (isRecord(value) && typeof value.documentId === "string" && recordId.test(value.documentId)
    && isText(value.title) && typeof value.version === "number" && Number.isSafeInteger(value.version) && value.version > 0
    && isControlDate(value.evidenceOn)
    && (value.uploadedThrough === undefined || isText(value.uploadedThrough)));
}

function isTimestamp(value: unknown) {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

export function isEvidenceItem(value: unknown): value is EvidenceItem {
  if (!isRecord(value)) return false;
  const item = value;
  return typeof item.id === "string" && recordId.test(item.id)
    && (item.libraryItemId === null || isText(item.libraryItemId))
    && typeof item.revision === "number" && Number.isSafeInteger(item.revision) && item.revision > 0
    && isDefinition(item)
    && (item.status === "active" || item.status === "not_applicable" || item.status === "retired")
    && typeof item.state === "string" && states.includes(item.state)
    && (item.notApplicableReason === null || isText(item.notApplicableReason))
    && (item.dueOn === null || isControlDate(item.dueOn))
    && isLinkedDocument(item.latestDocument)
    && typeof item.documentCount === "number" && Number.isSafeInteger(item.documentCount) && item.documentCount >= 0
    && isPerson(item.revisedBy) && isTimestamp(item.revisedAt);
}

function itemsPath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/evidence-items`;
}

/** One page of a control's items, oldest first; `after` is the last item of the page before. */
export async function listEvidenceItems(
  access: WorkspaceAccess, controlId: string, after: string | null, signal: AbortSignal,
): Promise<ScopePage<EvidenceItem>> {
  const query = after ? `?${new URLSearchParams({ after })}` : "";
  const { items, nextAfter } = await requestControlPayload(itemsPath(controlId) + query, access, { signal });
  if (!Array.isArray(items) || !items.every(isEvidenceItem)
    || (nextAfter !== null && (typeof nextAfter !== "string" || !recordId.test(nextAfter)))) {
    throw new Error("Invalid evidence item page");
  }
  return { items, nextBefore: nextAfter };
}

async function write(path: string, access: WorkspaceAccess, body: object, signal?: AbortSignal): Promise<EvidenceItem> {
  const { item } = await requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isEvidenceItem(item)) throw new ControlScopeError();
  return item;
}

export function addEvidenceItem(
  access: WorkspaceAccess, controlId: string, definition: EvidenceItemDefinition, requestId: string, signal?: AbortSignal,
) {
  const body: AddInput = { ...definition, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  return write(itemsPath(controlId), access, body, signal);
}

export function reviseEvidenceItem(
  access: WorkspaceAccess,
  controlId: string,
  item: EvidenceItem,
  change: Pick<ReviseInput, "status" | "notApplicableReason"> & EvidenceItemDefinition,
  requestId: string,
  signal?: AbortSignal,
) {
  const body: ReviseInput = {
    ...change, expectedRevision: item.revision, requestId, workspaceId: access.workspaceId, memberId: access.memberId,
  };
  return write(`${itemsPath(controlId)}/${encodeURIComponent(item.id)}/revisions`, access, body, signal);
}

export async function linkEvidenceItemDocument(
  access: WorkspaceAccess, controlId: string, itemId: string, choice: ItemDocumentChoice, requestId: string, signal?: AbortSignal,
) {
  const body: LinkInput = { ...choice, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const item = await write(`${itemsPath(controlId)}/${encodeURIComponent(itemId)}/documents`, access, body, signal);
  if (item.id !== itemId) throw new ControlScopeError();
  return item;
}

/** The definition fields of an item, as a revision sends them back. */
export function definitionOf(item: EvidenceItem): EvidenceItemDefinition {
  return {
    name: item.name,
    description: item.description,
    type: item.type,
    cadence: item.cadence,
    interval: item.interval,
    providingRole: item.providingRole,
    need: item.need,
    requiredWhen: item.requiredWhen,
    rule: item.rule,
  };
}

export type EvidenceItemLibraryChanges = components["schemas"]["EvidenceItemLibraryChanges"];
export type EvidenceItemLibraryChange = components["schemas"]["EvidenceItemLibraryChange"];
type ApplyChangesInput = components["schemas"]["ApplyEvidenceItemLibraryChanges"];

function isLibraryChanges(value: unknown): value is Pick<EvidenceItemLibraryChanges, "version" | "changes"> {
  if (typeof value !== "object" || value === null) return false;
  const changes = value as Record<string, unknown>;
  return typeof changes.version === "number" && Array.isArray(changes.changes)
    && changes.changes.every((change: unknown) => {
      if (typeof change !== "object" || change === null) return false;
      const entry = change as Record<string, unknown>;
      return isText(entry.libraryItemId) && (entry.change === "added" || entry.change === "changed")
        && isRecord(entry.shipped) && isDefinition(entry.shipped);
    });
}

/** What the shipped item set would add to or change on the control; empty for a control not adopted from the library. */
export async function readLibraryChanges(access: WorkspaceAccess, controlId: string, signal: AbortSignal) {
  const payload = await requestControlPayload(`${itemsPath(controlId)}/library-changes`, access, { signal });
  if (!isLibraryChanges(payload)) throw new Error("Invalid evidence item changes");
  return { version: payload.version, changes: payload.changes };
}

export async function applyLibraryChanges(
  access: WorkspaceAccess, controlId: string, version: number, libraryItemIds: string[], requestId: string, signal?: AbortSignal,
) {
  const body: ApplyChangesInput = { version, libraryItemIds, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const payload = await requestControlPayload(`${itemsPath(controlId)}/library-changes`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isLibraryChanges(payload)) throw new ControlScopeError();
  return { version: payload.version, changes: payload.changes };
}

export type EvidenceItemRevision = components["schemas"]["EvidenceItemRevision"] & { id: string };

export const ITEM_STATUS_LABELS: Record<EvidenceItemStatus, string> = {
  active: "Active",
  not_applicable: "Not applicable",
  retired: "Retired",
};

function isRevision(value: unknown): value is components["schemas"]["EvidenceItemRevision"] {
  if (!isRecord(value)) return false;
  const revision = value;
  return typeof revision.revision === "number" && Number.isSafeInteger(revision.revision) && revision.revision > 0
    && isRecord(revision.definition) && isDefinition(revision.definition)
    && oneOf(ITEM_STATUS_LABELS, revision.status)
    && (revision.notApplicableReason === null || isText(revision.notApplicableReason))
    && isPerson(revision.revisedBy) && isTimestamp(revision.revisedAt);
}

/** One page of an item's revisions, newest first; `before` is the oldest revision of the page before. */
export async function listEvidenceItemRevisions(
  access: WorkspaceAccess, controlId: string, itemId: string, before: string | null, signal: AbortSignal,
): Promise<ScopePage<EvidenceItemRevision>> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const path = `${itemsPath(controlId)}/${encodeURIComponent(itemId)}/revisions${query}`;
  const { revisions, nextBefore } = await requestControlPayload(path, access, { signal });
  if (!Array.isArray(revisions) || !revisions.every(isRevision)
    || (nextBefore !== null && (typeof nextBefore !== "string" || !recordId.test(nextBefore)))) {
    throw new Error("Invalid evidence item history");
  }
  return { items: revisions.map((revision) => ({ ...revision, id: String(revision.revision) })), nextBefore };
}
