import { ApiError, decodeWorkspaceAccess, type WorkspaceAccess } from "../../api";
import type { components, operations } from "../../generated/schema";
import { sameAccess } from "../../shared/access";
import { readApiError } from "../../shared/apiError";
import { isNonEmptyString, isNonNegativeSafeInteger, isRecord } from "../../shared/decoders";
import { parseFilename, saveBlob, spreadsheetDelimiter } from "../../shared/download";
import { EXPORT_TIMEOUT_MS, withRequestTimeout } from "../../shared/timeouts";

type Schemas = components["schemas"];
export type DoraRegister = Schemas["DoraRegister"];
export type DoraRegisterVendor = Schemas["DoraRegisterVendor"];
export type DoraEntity = Schemas["DoraEntity"];
export type DoraFunction = Schemas["DoraFunction"];
export type DoraGroupUnit = Schemas["DoraGroupUnit"];
export type GroupPlace = Schemas["GroupPlace"];
/** A list of the register that is replaced as a whole, with the revision a save builds on. */
export type RegisterList<T> = { revision: number; items: T[] };
export type DoraGap = Schemas["DoraGap"];
type Rows<Name extends "listVendorIctContracts" | "listVendorIctProvider" | "listVendorIctSubcontractors"> =
  operations[Name]["responses"][200]["content"]["application/json"]["items"][number];
export type IctContract = Rows<"listVendorIctContracts">;
export type IctProvider = Rows<"listVendorIctProvider">;
export type IctSubcontractor = Rows<"listVendorIctSubcontractors">;

const REGISTER_PATH = "/api/vendors/dora-register";

function isVendor(row: unknown): row is DoraRegisterVendor {
  return isRecord(row) && isNonEmptyString(row.id) && isNonEmptyString(row.name) && Array.isArray(row.missing)
    && Array.isArray(row.contracts)
    && row.contracts.every((contract) => isRecord(contract) && isNonEmptyString(contract.reference) && Array.isArray(contract.missing))
    && Array.isArray(row.subcontractors)
    && row.subcontractors.every((entry) => isRecord(entry) && isNonEmptyString(entry.name) && Array.isArray(entry.missing));
}

function isFunction(row: unknown): row is DoraFunction {
  return isRecord(row) && isNonNegativeSafeInteger(row.number) && isNonEmptyString(row.name) && typeof row.isSupport === "boolean";
}

function isUnit(row: unknown): row is DoraGroupUnit {
  return isRecord(row) && isNonNegativeSafeInteger(row.number) && isNonEmptyString(row.name) && typeof row.isBranch === "boolean" && isRecord(row.place);
}

const hasEntity = (data: Record<string, unknown>) => isRecord(data.entity);

/** The answer of a read or a save, once it is this member's own. */
async function readOwn(access: WorkspaceAccess, response: Response, isOwn: (data: Record<string, unknown>) => boolean): Promise<Record<string, unknown>> {
  if (!response.ok) throw await readApiError(response);
  const data: unknown = await response.json();
  if (!isRecord(data) || !isOwn(data)) throw new ApiError(500);
  if (!sameAccess(access, decodeWorkspaceAccess(data.access))) throw new ApiError(403);
  return data;
}

export async function readDoraRegister(access: WorkspaceAccess, signal: AbortSignal): Promise<DoraRegister> {
  const data = await readOwn(access, await fetch(REGISTER_PATH, { cache: "no-store", signal: withRequestTimeout(signal) }), hasEntity);
  const isFunctionRow = (row: unknown) => isRecord(row) && isFunction(row.function) && Array.isArray(row.missing) && isNonNegativeSafeInteger(row.contracts);
  const isUnitRow = (row: unknown) => isRecord(row) && isUnit(row.unit) && Array.isArray(row.missing) && typeof row.isInUse === "boolean";
  const lists = [data.vendors, data.withoutContract];
  if (!isNonNegativeSafeInteger(data.entityRevision) || !Array.isArray(data.entityMissing) || !Array.isArray(data.countries)
    || !Array.isArray(data.overarchingReferences) || !lists.every((list) => Array.isArray(list) && list.every(isVendor))
    || !isNonNegativeSafeInteger(data.functionRevision) || !Array.isArray(data.functions) || !data.functions.every(isFunctionRow)
    || !isNonNegativeSafeInteger(data.groupRevision) || !Array.isArray(data.group) || !data.group.every(isUnitRow)) {
    throw new ApiError(500);
  }
  return data as unknown as DoraRegister;
}

export async function saveDoraEntity(access: WorkspaceAccess, write: {
  expectedRevision: number; requestId: string; entity: DoraEntity;
}): Promise<void> {
  await readOwn(access, await fetch(`${REGISTER_PATH}/entity`, {
    method: "PUT", cache: "no-store", signal: withRequestTimeout(),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...write, workspaceId: access.workspaceId, memberId: access.memberId }),
  }), hasEntity);
}

export const functionsOf = ({ functionRevision, functions }: DoraRegister): RegisterList<DoraFunction> =>
  ({ revision: functionRevision, items: functions.map((row) => row.function) });

export const groupOf = ({ groupRevision, group }: DoraRegister): RegisterList<DoraGroupUnit> =>
  ({ revision: groupRevision, items: group.map((row) => row.unit) });

type ListWrite<T> = { expectedRevision: number; requestId: string; items: T[] };

/** Replaces the whole list. A row without a number is new, and the server gives it one. */
async function saveList<T>(access: WorkspaceAccess, name: "functions" | "group", write: ListWrite<T>, isRow: (row: unknown) => boolean): Promise<void> {
  await readOwn(access, await fetch(`${REGISTER_PATH}/${name}`, {
    method: "PUT", cache: "no-store", signal: withRequestTimeout(),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...write, workspaceId: access.workspaceId, memberId: access.memberId }),
  }), (data) => Array.isArray(data.items) && data.items.every(isRow));
}

export const saveDoraFunctions = (access: WorkspaceAccess, write: ListWrite<DoraFunction>) => saveList(access, "functions", write, isFunction);
export const saveDoraGroup = (access: WorkspaceAccess, write: ListWrite<DoraGroupUnit>) => saveList(access, "group", write, isUnit);

/** Saves the ZIP with one CSV file for each official template. */
export async function downloadDoraRegister(): Promise<void> {
  const separator = spreadsheetDelimiter() === ";" ? "semicolon" : "comma";
  const response = await fetch(`${REGISTER_PATH}/export?separator=${separator}`, {
    cache: "no-store", signal: withRequestTimeout(undefined, EXPORT_TIMEOUT_MS),
  });
  if (!response.ok) throw await readApiError(response);
  saveBlob(await response.blob(), parseFilename(response.headers.get("Content-Disposition"), "dora-register.zip"));
}
