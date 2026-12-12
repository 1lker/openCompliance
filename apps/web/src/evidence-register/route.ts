import { isValidMemberId } from "../assignment-members/transport";
import { isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { isProgramRecordId } from "../program-scope/transport";
import { TITLE_MAX } from "../shared/limits";

export type RegisterState = components["schemas"]["RegisterState"];

export const REGISTER_STATES: readonly RegisterState[] = ["overdue", "stale", "due_soon", "never_provided", "collected"];

/** The owner filter value for requests whose assignee may no longer be asked for evidence. */
export const NO_OWNER = "none";

/** The register's filters, as the URL keeps them. */
export type RegisterFilters = {
  q: string;
  state: RegisterState[];
  owner: string[];
  framework: string[];
  control: string[];
};

export const EMPTY_REGISTER_FILTERS: RegisterFilters = {
  q: "",
  state: [],
  owner: [],
  framework: [],
  control: [],
};

export type RegisterCursor = { dueOn: string; controlId: string; id: string };

export type RegisterPeekTarget = { controlId: string; id: string };

export type RegisterRoute = RegisterFilters & {
  cursor: RegisterCursor | null;
  peek: RegisterPeekTarget | null;
};

const FILTER_KEYS = ["state", "owner", "framework", "control"] as const;
const CURSOR_KEYS = { dueOn: "afterDueOn", controlId: "afterControlId", id: "afterId" } as const;
const CONTROL_CHARACTERS = /[\u0000-\u001F\u007F-\u009F]/g;

export const requestsSearch = "?view=evidence&section=requests";

export function isEvidenceRequestsRoute(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.get("view") === "evidence" && params.get("section") === "requests";
}

export function capRegisterSearch(raw: string): string {
  return Array.from(raw.replace(CONTROL_CHARACTERS, "")).slice(0, TITLE_MAX).join("");
}

export function hasActiveRegisterFilters(filters: RegisterFilters): boolean {
  return filters.q.trim().length > 0
    || filters.state.length > 0
    || filters.owner.length > 0
    || filters.framework.length > 0
    || filters.control.length > 0;
}

export function registerPeekValue(target: RegisterPeekTarget): string {
  return `request:${target.controlId}:${target.id}`;
}

export function parseRegisterPeek(value: string | null): RegisterPeekTarget | null {
  if (!value || !value.startsWith("request:")) return null;
  const parts = value.split(":");
  if (parts.length !== 3) return null;
  const [, controlId, id] = parts;
  return controlId && id && isProgramRecordId(controlId) && isProgramRecordId(id) ? { controlId, id } : null;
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
  const rawQuery = params.get("q");
  return {
    q: rawQuery ? capRegisterSearch(rawQuery).trim() : "",
    state: listOf(params, "state").filter((value): value is RegisterState => REGISTER_STATES.includes(value as RegisterState)),
    owner: listOf(params, "owner").filter((value) => value === NO_OWNER || isValidMemberId(value)),
    framework: listOf(params, "framework").filter(isProgramRecordId),
    control: listOf(params, "control").filter(isProgramRecordId),
    cursor: isControlDate(dueOn) && isProgramRecordId(controlId) && isProgramRecordId(id) ? { dueOn, controlId, id } : null,
    peek: parseRegisterPeek(params.get("peek")),
  };
}

/** The register's search with these filters, on the page after `cursor`, optionally with a peek open. */
export function registerSearch(
  filters: RegisterFilters,
  cursor: RegisterCursor | null = null,
  peek: RegisterPeekTarget | null = null,
): string {
  const params = new URLSearchParams({ view: "evidence", section: "requests" });
  const trimmed = capRegisterSearch(filters.q).trim();
  if (trimmed) params.set("q", trimmed);
  for (const key of FILTER_KEYS) {
    if (filters[key].length > 0) params.set(key, filters[key].join(","));
  }
  if (cursor) {
    params.set(CURSOR_KEYS.dueOn, cursor.dueOn);
    params.set(CURSOR_KEYS.controlId, cursor.controlId);
    params.set(CURSOR_KEYS.id, cursor.id);
  }
  if (peek) {
    params.set("peek", registerPeekValue(peek));
  }
  return `?${params}`;
}

/** The query the API reads for these filters and page. */
export function registerQuery(route: RegisterRoute): URLSearchParams {
  const params = new URLSearchParams();
  const trimmed = capRegisterSearch(route.q).trim();
  if (trimmed) params.set("q", trimmed);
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
