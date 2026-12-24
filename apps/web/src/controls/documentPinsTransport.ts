import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { isNonBlankString, isPositiveSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { ControlScopeError, isControlDate, requestControlPayload } from "./transport";

export type DocumentPin = components["schemas"]["DocumentPin"];
export type DocumentPinPage = components["schemas"]["DocumentPinPage"];
type PinInput = components["schemas"]["PinDocumentVersion"];
export type PinChoice = Pick<PinInput, "documentId" | "version" | "evidenceOn">;

const recordId = /^[1-9][0-9]*$/;
const digest = /^sha256:[a-f0-9]{64}$/;

export function isDocumentPin(value: unknown): value is DocumentPin {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" && recordId.test(value.id)
    && typeof value.controlId === "string" && recordId.test(value.controlId)
    && typeof value.documentId === "string" && recordId.test(value.documentId)
    && typeof value.documentTitle === "string" && typeof value.fileName === "string"
    && isPositiveSafeInteger(value.version) && isPositiveSafeInteger(value.latestVersion) && isPositiveSafeInteger(value.controlRevision)
    && (value.digest === undefined || (typeof value.digest === "string" && digest.test(value.digest)))
    && isControlDate(value.evidenceOn)
    && isTimestamp(value.uploadedAt)
    && isTimestamp(value.pinnedAt)
    && typeof value.pinnedByMemberId === "string"
    && (value.pinnedByName == null || typeof value.pinnedByName === "string")
    && (value.uploadedThrough === undefined || isNonBlankString(value.uploadedThrough))
    && typeof value.newerVersionExists === "boolean" && typeof value.newestOnItem === "boolean"
    && (value.changedControlRevision === undefined || isPositiveSafeInteger(value.changedControlRevision))
    && (value.confirmedAt === undefined || (isTimestamp(value.confirmedAt) && typeof value.confirmedByMemberId === "string"))
    && (value.confirmedByName === undefined || typeof value.confirmedByName === "string");
}

function pinsPath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/document-pins`;
}

export async function listDocumentPins(
  access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal,
): Promise<DocumentPinPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const { pins, nextBefore } = await requestControlPayload(pinsPath(controlId) + query, access, { signal });
  if (!Array.isArray(pins) || !pins.every(isDocumentPin)
    || (nextBefore !== null && (typeof nextBefore !== "string" || !recordId.test(nextBefore)))) {
    throw new Error("Invalid document pin page");
  }
  return { access, pins, nextBefore };
}

/** Every document attached to the control, newest first. */
export async function listAllDocumentPins(access: WorkspaceAccess, controlId: string, signal: AbortSignal): Promise<DocumentPin[]> {
  const all: DocumentPin[] = [];
  let before: string | null = null;
  do {
    const page: DocumentPinPage = await listDocumentPins(access, controlId, before, signal);
    if (page.nextBefore !== null && page.pins.length === 0) throw new Error("Invalid document pin page");
    all.push(...page.pins);
    before = page.nextBefore;
  } while (before !== null);
  return all;
}

/** Records that a linked document still fits the control at `expectedRevision`. */
export async function confirmDocumentPin(access: WorkspaceAccess, controlId: string, pinId: string, expectedRevision: number) {
  const body: components["schemas"]["ConfirmDocumentPin"] = { workspaceId: access.workspaceId, memberId: access.memberId, expectedRevision };
  await requestControlPayload(`${pinsPath(controlId)}/${encodeURIComponent(pinId)}/confirm`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: withRequestTimeout(),
  });
}

export async function pinDocumentVersion(
  access: WorkspaceAccess,
  controlId: string,
  expectedRevision: number,
  choice: PinChoice,
  requestId: string,
  signal: AbortSignal,
): Promise<DocumentPin> {
  const body: PinInput = { ...choice, expectedRevision, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const { pin } = await requestControlPayload(pinsPath(controlId), access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isDocumentPin(pin) || pin.controlId !== controlId || pin.documentId !== choice.documentId
    || pin.version !== choice.version || pin.evidenceOn !== choice.evidenceOn) {
    throw new ControlScopeError();
  }
  return pin;
}
