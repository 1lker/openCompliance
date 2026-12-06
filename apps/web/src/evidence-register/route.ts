import { isValidMemberId } from "../assignment-members/transport";
import { isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { isProgramRecordId } from "../program-scope/transport";

export type RegisterState = components["schemas"]["RegisterState"];

export const REGISTER_STATES: readonly RegisterState[] = ["overdue", "stale", "due_soon", "never_provided", "collected"];

/** The owner filter value for requests whose assignee may no longer be asked for evidence. */
export const NO_OWNER = "none";

/** The register's filters and page, as the URL keeps them. */
export type RegisterFilters = {
  state: RegisterState[];
  owner: string[];
  framework: string[];
  control: string[];
};

export type RegisterCursor = { dueOn: string; controlId: string; id: string };

export type RegisterRoute = RegisterFilters & { cursor: RegisterCursor | null };

const FILTER_KEYS = ["state", "owner", "framework", "control"] as const;
const CURSOR_KEYS = { dueOn: "afterDueOn", controlId: "afterControlId", id: "afterId" } as const;

export const requestsSearch = "?view=evidence&section=requests";

/** The line under the Evidence title on the Requests tab (DESIGN.md 4.7). */
export const REQUESTS_DESCRIPTION = "Every evidence request in the workspace, with its owner, state and due date.";

export function isEvidenceRequestsRoute(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.get("view") === "evidence" && params.get("section") === "requests";
}

function listOf(params: URLSearchParams, key: string): string[] {
  const value = params.get(key);
  return value ? [...new Set(value.split(",").filter(Boolean))] : [];
}

export function parseRegisterRoute(search: string): RegisterRoute {
  const params = new URLSearchParams(search);
  const dueOn = params.get(CURSOR_KEYS.dueOn);
  const controlId = params.get(CURSOR_KEYS.controlId);
  const id = params.get(CURSOR_KEYS.id);
  return {
    state: listOf(params, "state").filter((value): value is RegisterState => REGISTER_STATES.includes(value as RegisterState)),
    owner: listOf(params, "owner").filter((value) => value === NO_OWNER || isValidMemberId(value)),
    framework: listOf(params, "framework").filter(isProgramRecordId),
    control: listOf(params, "control").filter(isProgramRecordId),
    cursor: isControlDate(dueOn) && isProgramRecordId(controlId) && isProgramRecordId(id) ? { dueOn, controlId, id } : null,
  };
}

/** The register's search with these filters, on the page after `cursor` (the first page without one). */
export function registerSearch(filters: RegisterFilters, cursor: RegisterCursor | null = null): string {
  const params = new URLSearchParams({ view: "evidence", section: "requests" });
  for (const key of FILTER_KEYS) {
    if (filters[key].length > 0) params.set(key, filters[key].join(","));
  }
  if (cursor) {
    params.set(CURSOR_KEYS.dueOn, cursor.dueOn);
    params.set(CURSOR_KEYS.controlId, cursor.controlId);
    params.set(CURSOR_KEYS.id, cursor.id);
  }
  return `?${params}`;
}

/** The query the API reads for these filters and page. */
export function registerQuery(route: RegisterRoute): URLSearchParams {
  const params = new URLSearchParams();
  for (const key of FILTER_KEYS) {
    if (route[key].length > 0) params.set(key, route[key].join(","));
  }
  if (route.cursor) {
    params.set(CURSOR_KEYS.dueOn, route.cursor.dueOn);
    params.set(CURSOR_KEYS.controlId, route.cursor.controlId);
    params.set(CURSOR_KEYS.id, route.cursor.id);
  }
  return params;
}
