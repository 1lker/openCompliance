import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { ControlScopeError, isControlDate, requestControlPayload } from "./transport";

export type DocumentPin = components["schemas"]["DocumentPin"];
export type DocumentPinPage = components["schemas"]["DocumentPinPage"];
type PinInput = components["schemas"]["PinDocumentVersion"];
export type PinChoice = Pick<PinInput, "documentId" | "version" | "evidenceOn">;

const recordId = /^[1-9][0-9]*$/;
const digest = /^sha256:[a-f0-9]{64}$/;

function isPositive(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

export function isDocumentPin(value: unknown): value is DocumentPin {
  if (typeof value !== "object" || value === null) return false;
  const pin = value as Record<string, unknown>;
  return typeof pin.id === "string" && recordId.test(pin.id)
    && typeof pin.controlId === "string" && recordId.test(pin.controlId)
    && typeof pin.documentId === "string" && recordId.test(pin.documentId)
    && typeof pin.documentTitle === "string" && typeof pin.fileName === "string"
    && isPositive(pin.version) && isPositive(pin.latestVersion) && isPositive(pin.controlRevision)
    && typeof pin.digest === "string" && digest.test(pin.digest)
    && isControlDate(pin.evidenceOn)
    && typeof pin.uploadedAt === "string" && Number.isFinite(Date.parse(pin.uploadedAt))
    && typeof pin.pinnedAt === "string" && Number.isFinite(Date.parse(pin.pinnedAt))
    && typeof pin.pinnedByMemberId === "string"
    && (pin.pinnedByName == null || typeof pin.pinnedByName === "string")
    && (pin.uploadedThrough === undefined || (typeof pin.uploadedThrough === "string" && pin.uploadedThrough.trim() !== ""))
    && typeof pin.newerVersionExists === "boolean";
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
