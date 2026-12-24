import { evidenceText } from "../evidence/messages";
import { isCheckStatus, isOptionalSelfReported, type WorkspaceAccess } from "../api";
import { INTERVAL_LABELS } from "../controls/evidenceType";
import { ControlScopeError, isControlDate, requestControlPayload, type EvidenceInterval } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import type { ScopePage } from "../program-scope/transport";
import {
  isNonBlankString,
  isNonNegativeSafeInteger,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";

export type EvidenceItem = components["schemas"]["EvidenceItem"];
export type EvidenceItemDefinition = components["schemas"]["EvidenceItemDefinition"];
export type EvidenceItemType = components["schemas"]["EvidenceItemType"];
export type EvidenceItemCadence = components["schemas"]["EvidenceItemCadence"];
export type EvidenceItemNeed = components["schemas"]["EvidenceItemNeed"];
export type EvidenceItemStatus = components["schemas"]["EvidenceItemStatus"];
type AddInput = components["schemas"]["AddEvidenceItem"];
type ReviseInput = components["schemas"]["ReviseEvidenceItem"];
type LinkInput = components["schemas"]["LinkItemDocument"];
type LinkRecordInput = components["schemas"]["LinkItemRecord"];
type UnlinkRecordInput = components["schemas"]["UnlinkItemRecord"];
type LinkCheckInput = components["schemas"]["LinkItemCheck"];
export type ItemDocumentChoice = Pick<LinkInput, "documentId" | "version" | "evidenceOn">;
export type ItemCheckChoice = Pick<LinkCheckInput, "checkId" | "evidenceRevisionDigest">;

/** An approved policy, or the approved Statement of Applicability, linked to an item. */
export type LinkedRecord = components["schemas"]["LinkedEvidenceRecord"];
export type ItemRecordChoice = components["schemas"]["EvidenceRecordChoice"];

export const ITEM_TYPE_LABELS: Record<EvidenceItemType, string> = {
  get document() { return evidenceText("evidence.document"); },
  get record() { return evidenceText("evidence.recordKeptAsWorkHappens"); },
  get recurring() { return evidenceText("evidence.recurringEvidence"); },
  get automated() { return evidenceText("evidence.automatedTest"); },
};

export const ITEM_CADENCE_LABELS: Record<EvidenceItemCadence, string> = {
  get when_it_happens() { return evidenceText("evidence.whenItHappens"); },
  get kept_current() { return evidenceText("evidence.keptCurrent"); },
  get continuous() { return evidenceText("evidence.continuous"); },
  get periodic() { return evidenceText("evidence.atAnIntervalYouSet"); },
};

export const ITEM_NEED_LABELS: Record<EvidenceItemNeed, string> = {
  get required() { return evidenceText("evidence.required"); },
  get suggested() { return evidenceText("evidence.suggested"); },
};

/**
 * How often an item's evidence is collected, falling back to the control's interval for periodic items.
 * A periodic item with no interval on it or its control has no cadence to show.
 */
export function cadenceText(
  { cadence, interval }: Pick<EvidenceItemDefinition, "cadence" | "interval">,
  controlInterval?: EvidenceInterval | null,
): string | null {
  if (cadence === "periodic") {
    const effective = interval ?? controlInterval ?? null;
    return effective ? INTERVAL_LABELS[effective] : null;
  }
  return ITEM_CADENCE_LABELS[cadence];
}

const recordId = /^[1-9][0-9]*$/;
const states: readonly string[] = ["missing", "current", "due_soon", "stale", "not_applicable"];

function oneOf<T extends string>(labels: Record<T, string>, value: unknown): value is T {
  return typeof value === "string" && Object.hasOwn(labels, value);
}

/** A person as a response names them: an ID with a display name. */
function isPerson(value: unknown) {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

/** Every field of what an item asks for, which items, revisions and library changes all carry. */
function isDefinition(value: Record<string, unknown>) {
  return isNonBlankString(value.name) && isNonBlankString(value.description) && isNonBlankString(value.providingRole)
    && oneOf(ITEM_TYPE_LABELS, value.type) && oneOf(ITEM_CADENCE_LABELS, value.cadence) && oneOf(ITEM_NEED_LABELS, value.need)
    && (value.interval === null || oneOf(INTERVAL_LABELS, value.interval))
    && (value.requiredWhen === null || isNonBlankString(value.requiredWhen))
    && (value.rule === null || isNonBlankString(value.rule));
}

const digestPattern = /^sha256:[a-f0-9]{64}$/;

function isLinkedDocument(value: unknown) {
  return value === null || (isRecord(value) && typeof value.pinId === "string" && recordId.test(value.pinId)
    && typeof value.documentId === "string" && recordId.test(value.documentId)
    && isNonBlankString(value.title) && isPositiveSafeInteger(value.version)
    && isControlDate(value.evidenceOn)
    && (value.changedControlRevision === undefined || isPositiveSafeInteger(value.changedControlRevision))
    && (value.uploadedThrough === undefined || isNonBlankString(value.uploadedThrough)));
}

function isLinkedCheck(value: unknown) {
  return value === null || (isRecord(value)
    && typeof value.linkId === "string" && recordId.test(value.linkId)
    && typeof value.checkId === "string" && value.checkId.length > 0 && !value.checkId.includes("\0")
    && typeof value.checkTitle === "string"
    && isCheckStatus(value.result)
    && isTimestamp(value.checkedAt)
    && typeof value.evidenceRevisionDigest === "string" && digestPattern.test(value.evidenceRevisionDigest)
    && isOptionalSelfReported(value.selfReported));
}

function isTestResult(value: unknown) {
  return value === undefined || (isRecord(value)
    && typeof value.checkId === "string" && value.checkId.length > 0 && !value.checkId.includes("\0")
    && typeof value.checkTitle === "string"
    && isCheckStatus(value.result)
    && isTimestamp(value.checkedAt));
}

/** A policy is named by its ID; the workspace has one statement, which needs none. */
function isRecordName(value: Record<string, unknown>) {
  return typeof value.title === "string" && (value.kind === "policy"
    ? typeof value.policyId === "string" && recordId.test(value.policyId)
    : value.kind === "statement" && value.policyId === null);
}

function isLinkedRecord(value: unknown): value is LinkedRecord {
  return isRecord(value) && typeof value.linkId === "string" && recordId.test(value.linkId) && isRecordName(value)
    && (value.inForce === null || (isRecord(value.inForce)
      && typeof value.inForce.recordId === "string" && recordId.test(value.inForce.recordId)
      && isPositiveSafeInteger(value.inForce.version) && isControlDate(value.inForce.evidenceOn)))
    && isTimestamp(value.linkedAt) && (value.linkedBy === null || isPerson(value.linkedBy));
}

function isRecordChoice(value: unknown): value is ItemRecordChoice {
  return isRecord(value) && isRecordName(value) && isPositiveSafeInteger(value.version) && isControlDate(value.evidenceOn);
}

export function isEvidenceItem(value: unknown): value is EvidenceItem {
  if (!isRecord(value)) return false;
  const item = value;
  return typeof item.id === "string" && recordId.test(item.id)
    && (item.libraryItemId === null || isNonBlankString(item.libraryItemId))
    && isPositiveSafeInteger(item.revision)
    && isDefinition(item)
    && (item.status === "active" || item.status === "not_applicable" || item.status === "retired")
    && typeof item.state === "string" && states.includes(item.state)
    && (item.notApplicableReason === null || isNonBlankString(item.notApplicableReason))
    && (item.dueOn === null || isControlDate(item.dueOn))
    && isLinkedDocument(item.latestDocument)
    && isNonNegativeSafeInteger(item.documentCount)
    && Array.isArray(item.records) && item.records.every(isLinkedRecord)
    && isLinkedCheck(item.latestCheck)
    && isTestResult(item.testResult)
    && isNonNegativeSafeInteger(item.checkCount)
    && (item.failedCheckCount === undefined || isNonNegativeSafeInteger(item.failedCheckCount))
    && (item.latestFailedCheckAt === undefined || item.latestFailedCheckAt === null || isTimestamp(item.latestFailedCheckAt))
    && (item.insufficientCheckCount === undefined || isNonNegativeSafeInteger(item.insufficientCheckCount))
    && (item.linkedCheckIds === undefined
      || (Array.isArray(item.linkedCheckIds)
        && item.linkedCheckIds.every((id) => typeof id === "string" && id.length > 0 && !id.includes("\0"))))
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

export async function linkEvidenceItemCheck(
  access: WorkspaceAccess, controlId: string, itemId: string, choice: ItemCheckChoice, requestId: string, signal?: AbortSignal,
) {
  const body: LinkCheckInput = { ...choice, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const item = await write(`${itemsPath(controlId)}/${encodeURIComponent(itemId)}/checks`, access, body, signal);
  if (item.id !== itemId) throw new ControlScopeError();
  return item;
}

/** What the member can link to an item of the control: the policies in force and the approved statement. */
export async function listItemRecordChoices(access: WorkspaceAccess, controlId: string, signal: AbortSignal) {
  const { choices } = await requestControlPayload(`${itemsPath(controlId)}/record-choices`, access, { signal });
  if (!Array.isArray(choices) || !choices.every(isRecordChoice)) throw new Error("Invalid evidence record choices");
  return choices;
}

export async function linkEvidenceItemRecord(
  access: WorkspaceAccess, controlId: string, itemId: string, { kind, policyId }: Pick<ItemRecordChoice, "kind" | "policyId">, requestId: string,
) {
  const body: LinkRecordInput = { kind, policyId, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const item = await write(`${itemsPath(controlId)}/${encodeURIComponent(itemId)}/records`, access, body);
  if (item.id !== itemId) throw new ControlScopeError();
  return item;
}

export async function unlinkEvidenceItemRecord(
  access: WorkspaceAccess, controlId: string, itemId: string, linkId: string, requestId: string,
) {
  const body: UnlinkRecordInput = { requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const path = `${itemsPath(controlId)}/${encodeURIComponent(itemId)}/records/${encodeURIComponent(linkId)}/unlink`;
  const item = await write(path, access, body);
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
  if (!isRecord(value)) return false;
  return typeof value.version === "number" && Array.isArray(value.changes)
    && value.changes.every((change: unknown) => {
      if (!isRecord(change)) return false;
      return isNonBlankString(change.libraryItemId) && (change.change === "added" || change.change === "changed")
        && isRecord(change.shipped) && isDefinition(change.shipped);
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
  get active() { return evidenceText("evidence.active"); },
  get not_applicable() { return evidenceText("evidence.notApplicable"); },
  get retired() { return evidenceText("evidence.retired"); },
};

function isRevision(value: unknown): value is components["schemas"]["EvidenceItemRevision"] {
  if (!isRecord(value)) return false;
  const revision = value;
  return isPositiveSafeInteger(revision.revision)
    && isRecord(revision.definition) && isDefinition(revision.definition)
    && oneOf(ITEM_STATUS_LABELS, revision.status)
    && (revision.notApplicableReason === null || isNonBlankString(revision.notApplicableReason))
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

export type RequiredDocument = components["schemas"]["RequiredDocument"];

function isRequiredDocument(item: unknown): item is RequiredDocument {
  return isRecord(item)
    && typeof item.id === "string" && recordId.test(item.id)
    && typeof item.controlId === "string" && recordId.test(item.controlId)
    && isNonBlankString(item.controlTitle) && isNonBlankString(item.name)
    && isNonBlankString(item.providingRole) && typeof item.canPin === "boolean"
    && (item.need === "required" || item.need === "suggested")
    && typeof item.state === "string" && item.state !== "not_applicable" && states.includes(item.state)
    && (item.dueOn === null || isControlDate(item.dueOn));
}

export type RequiredDocumentPage = ScopePage<RequiredDocument> & {
  counts: components["schemas"]["RequiredDocumentCounts"];
};

export async function listRequiredDocuments(
  access: WorkspaceAccess, search: string, after: string | null, signal: AbortSignal,
): Promise<RequiredDocumentPage> {
  const params = new URLSearchParams();
  if (after) params.set("after", after);
  if (search) params.set("search", search);
  const query = params.size ? `?${params}` : "";
  const { items, nextAfter, counts } = await requestControlPayload("/api/required-documents" + query, access, { signal });
  if (!Array.isArray(items) || !items.every(isRequiredDocument)
    || !isRecord(counts) || !isNonNegativeSafeInteger(counts.missing)
    || !isNonNegativeSafeInteger(counts.dueOrStale) || !isNonNegativeSafeInteger(counts.collected)
    || (nextAfter !== null && (typeof nextAfter !== "string" || !recordId.test(nextAfter)))) {
    throw new Error("Invalid required document page");
  }
  return {
    items, nextBefore: nextAfter,
    counts: { missing: counts.missing, dueOrStale: counts.dueOrStale, collected: counts.collected },
  };
}
