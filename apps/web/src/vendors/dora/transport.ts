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
export type DoraGap = Schemas["DoraGap"];
type Rows<Name extends "listVendorIctContracts" | "listVendorIctProvider"> =
  operations[Name]["responses"][200]["content"]["application/json"]["items"][number];
export type IctContract = Rows<"listVendorIctContracts">;
export type IctProvider = Rows<"listVendorIctProvider">;

const REGISTER_PATH = "/api/vendors/dora-register";

function isVendor(row: unknown): row is DoraRegisterVendor {
  return isRecord(row) && isNonEmptyString(row.id) && isNonEmptyString(row.name) && Array.isArray(row.missing)
    && Array.isArray(row.contracts)
    && row.contracts.every((contract) => isRecord(contract) && isNonEmptyString(contract.reference) && Array.isArray(contract.missing));
}

/** The answer of a read or a save, once it is this member's own. */
async function readOwn(access: WorkspaceAccess, response: Response): Promise<Record<string, unknown>> {
  if (!response.ok) throw await readApiError(response);
  const data: unknown = await response.json();
  if (!isRecord(data) || !isRecord(data.entity)) throw new ApiError(500);
  if (!sameAccess(access, decodeWorkspaceAccess(data.access))) throw new ApiError(403);
  return data;
}

export async function readDoraRegister(access: WorkspaceAccess, signal: AbortSignal): Promise<DoraRegister> {
  const data = await readOwn(access, await fetch(REGISTER_PATH, { cache: "no-store", signal: withRequestTimeout(signal) }));
  const lists = [data.vendors, data.withoutContract];
  if (!isNonNegativeSafeInteger(data.entityRevision) || !Array.isArray(data.entityMissing) || !Array.isArray(data.countries)
    || !Array.isArray(data.overarchingReferences) || !lists.every((list) => Array.isArray(list) && list.every(isVendor))) {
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
  }));
}

/** Saves the ZIP with one CSV file for each official template. */
export async function downloadDoraRegister(): Promise<void> {
  const separator = spreadsheetDelimiter() === ";" ? "semicolon" : "comma";
  const response = await fetch(`${REGISTER_PATH}/export?separator=${separator}`, {
    cache: "no-store", signal: withRequestTimeout(undefined, EXPORT_TIMEOUT_MS),
  });
  if (!response.ok) throw await readApiError(response);
  saveBlob(await response.blob(), parseFilename(response.headers.get("Content-Disposition"), "dora-register.zip"));
}
