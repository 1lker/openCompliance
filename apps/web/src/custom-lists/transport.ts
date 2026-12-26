import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isProgramRecordId } from "../program-scope/transport";
import { sessionScopeKey } from "../shared/access";
import {
  isNonBlankString, isNonNegativeSafeInteger, isNullableString, isRecord, isTimestamp,
} from "../shared/decoders";

export type CustomList = components["schemas"]["CustomList"];
export type CustomListSend = components["schemas"]["CustomListSend"];
export type FoundListRecord = components["schemas"]["FoundListRecord"];

const listsPath = "/api/custom-lists";
/** The start of a people record ID that names a record of one of the workspace's own lists. */
export const LIST_RECORD_PREFIX = "custom_list_record:";

export const customListsKey = (access: WorkspaceAccess) => ["custom-lists", ...sessionScopeKey(access)] as const;

/** Where a script sends the records of a list. */
export const sendPath = (list: CustomList) => `/api/v1/custom-lists/${list.id}/records`;

function isUse(value: unknown): boolean {
  return isRecord(value) && isNonBlankString(value.id) && isNonBlankString(value.name);
}

function isSend(value: unknown): value is CustomListSend {
  return isRecord(value) && isTimestamp(value.readAt) && isTimestamp(value.receivedAt)
    && [value.complete, value.erased, value.outdated].every((flag) => typeof flag === "boolean")
    && isNonNegativeSafeInteger(value.recordCount)
    && (value.shrunkFrom === null || isNonNegativeSafeInteger(value.shrunkFrom))
    && isNonBlankString(value.tokenName);
}

function isList(value: unknown): value is CustomList {
  return isRecord(value) && isProgramRecordId(value.id) && isNonBlankString(value.name) && isTimestamp(value.createdAt)
    && (value.latest === null || isSend(value.latest))
    && Array.isArray(value.columns) && value.columns.every((column) => isRecord(column) && isNonBlankString(column.name))
    && Array.isArray(value.tests) && value.tests.every(isUse)
    && Array.isArray(value.tokens) && value.tokens.every(isUse);
}

function listsOf(lists: unknown): CustomList[] {
  if (!Array.isArray(lists) || !lists.every(isList)) throw new Error("Invalid custom lists");
  return lists;
}

/** The lists the workspace sends from its own systems, by name. */
export async function readCustomLists(access: WorkspaceAccess, signal: AbortSignal): Promise<CustomList[]> {
  const { lists } = await requestControlPayload(listsPath, access, { signal });
  return listsOf(lists);
}

export async function createCustomList(access: WorkspaceAccess, name: string, requestId: string,
  signal: AbortSignal): Promise<CustomList> {
  const body: components["schemas"]["CreateCustomList"] = { name, requestId };
  const { list } = await requestControlPayload(listsPath, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (!isList(list)) throw new Error("Invalid custom list");
  return list;
}

/** Removes the list with its records; returns the lists left. */
export async function removeCustomList(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<CustomList[]> {
  const { lists } = await requestControlPayload(`${listsPath}/${id}`, access, { method: "DELETE", signal });
  return listsOf(lists);
}

function isFoundRecord(value: unknown): value is FoundListRecord {
  return isRecord(value) && typeof value.recordId === "string" && value.recordId.startsWith(LIST_RECORD_PREFIX)
    && isNonBlankString(value.listName) && isNonBlankString(value.recordKey)
    && isNullableString(value.name) && isNullableString(value.email)
    && isNullableString(value.serialNumber) && isRecord(value.fields);
}

/** Records of the workspace's own lists with a value that holds the text, such as a person's email; the first ones without a text. */
export async function findListRecords(access: WorkspaceAccess, search: string, signal: AbortSignal) {
  const { records, hasMore } = await requestControlPayload(
    `${listsPath}/records?${new URLSearchParams({ search })}`, access, { signal });
  if (!Array.isArray(records) || !records.every(isFoundRecord) || typeof hasMore !== "boolean") {
    throw new Error("Invalid list records");
  }
  return { items: records, hasMore };
}
