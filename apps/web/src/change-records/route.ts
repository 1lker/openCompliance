import { listDisplay, type ListDisplay } from "../ui/listDisplay";
import { hrefForViewSearch } from "../routes/paths";
import { CHANGE_CATEGORIES, CHANGE_SOURCES, CHANGE_STATES, CHANGE_TYPES } from "./constants";
import type { ChangeCategory, ChangeSort, ChangeSource, ChangeState, ChangeType } from "./types";

export type ChangeRecordTab = "overview" | "implementation" | "history";

export const CHANGE_RECORD_TABS: readonly ChangeRecordTab[] = ["overview", "implementation", "history"];

/** The order of a register address that names none: who must act first. */
export const DEFAULT_CHANGE_SORT: ChangeSort = "needs_action";

export const CHANGE_SORT_OPTIONS: { value: ChangeSort; labelKey: string }[] = [
  { value: "needs_action", labelKey: "changes.needsActionFirst" },
  { value: "newest", labelKey: "changes.newestFirst" },
  { value: "title_asc", labelKey: "changes.titleAscending" },
  { value: "title_desc", labelKey: "changes.titleDescending" },
  { value: "date_desc", labelKey: "changes.latestDate" },
  { value: "date_asc", labelKey: "changes.earliestDate" },
];

const display = listDisplay("type", ["number", "type", "requester", "schedule"]);

export interface ChangeRegisterRoute extends ListDisplay {
  q: string;
  from: string;
  to: string;
  state: ChangeState | null;
  type: ChangeType | null;
  category: ChangeCategory | null;
  source: ChangeSource | null;
  sort: ChangeSort;
  /** Cursor of the newest order; every other order pages by `page` alone. */
  after: string | null;
  page: number;
  peekId: string | null;
}

export interface ChangeRecordPageRoute {
  changeId: string;
  tab: ChangeRecordTab;
  register: Omit<ChangeRegisterRoute, "peekId">;
}

const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const RECORD_ID_PATTERN = /^[1-9][0-9]{0,18}$/;

export function isValidChangeId(value: string | null | undefined): value is string {
  return typeof value === "string" && RECORD_ID_PATTERN.test(value) && BigInt(value) <= 9223372036854775807n;
}

function validDate(value: string | null): string {
  if (!value || !DATE_PATTERN.test(value)) return "";
  const parsed = new Date(`${value}T00:00:00Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().startsWith(`${value}T`) ? value : "";
}

function validEnum<T extends string>(value: string | null, allowed: readonly T[]): T | null {
  return value !== null && (allowed as readonly string[]).includes(value) ? (value as T) : null;
}

function parsePeekId(value: string | null): string | null {
  if (!value) return null;
  const id = value.startsWith("change:") ? value.slice("change:".length) : value;
  return isValidChangeId(id) ? id : null;
}

function parseSort(value: string | null): ChangeSort {
  return CHANGE_SORT_OPTIONS.find((option) => option.value === value)?.value ?? DEFAULT_CHANGE_SORT;
}

function parseSortedPage(value: string | null): number {
  if (!value || !/^[1-9][0-9]{0,6}$/.test(value)) return 1;
  return Number(value);
}

function parsePageNumber(value: string | null, hasAfter: boolean): number {
  if (!hasAfter) return 1;
  if (!value || !/^[1-9][0-9]*$/.test(value)) return 2;
  const parsed = Number.parseInt(value, 10);
  return Number.isSafeInteger(parsed) && parsed >= 2 ? parsed : 2;
}

export function parseChangeRegisterRoute(search: string): ChangeRegisterRoute {
  const params = new URLSearchParams(search);
  const cursor = params.get("after");
  const sort = params.get("sort") === null && cursor && isValidChangeId(cursor) ? "newest" : parseSort(params.get("sort"));
  const afterRaw = sort === "newest" ? cursor : null;
  const after = afterRaw && isValidChangeId(afterRaw) ? afterRaw : null;
  return {
    q: params.get("q") ?? "",
    from: validDate(params.get("from")),
    to: validDate(params.get("to")),
    state: validEnum(params.get("state"), CHANGE_STATES),
    type: validEnum(params.get("type"), CHANGE_TYPES),
    category: validEnum(params.get("category"), CHANGE_CATEGORIES),
    source: validEnum(params.get("source"), CHANGE_SOURCES),
    ...display.read(params),
    sort,
    after,
    page: sort === "newest" ? parsePageNumber(params.get("page"), after !== null) : parseSortedPage(params.get("page")),
    peekId: parsePeekId(params.get("peek")),
  };
}

/** Sets a picked order and the page of a register route on search params: the cursor in newest order, a page number otherwise. */
function setPaging(params: URLSearchParams, route: Pick<ChangeRegisterRoute, "sort" | "after" | "page">) {
  if (route.sort !== DEFAULT_CHANGE_SORT && !(route.sort === "newest" && route.after)) params.set("sort", route.sort);
  if (route.sort !== "newest") {
    if (route.page >= 2) params.set("page", String(route.page));
  } else if (route.after) {
    params.set("after", route.after);
    if (route.page >= 2) params.set("page", String(route.page));
  }
}

export function buildChangeRegisterSearch(route: ChangeRegisterRoute): string {
  const params = new URLSearchParams({ view: "changes" });
  if (route.q.trim()) params.set("q", route.q);
  if (route.from) params.set("from", route.from);
  if (route.to) params.set("to", route.to);
  if (route.state) params.set("state", route.state);
  if (route.type) params.set("type", route.type);
  if (route.category) params.set("category", route.category);
  if (route.source) params.set("source", route.source);
  display.write(params, route);
  setPaging(params, route);
  if (route.peekId) params.set("peek", `change:${route.peekId}`);
  return `?${params}`;
}

export function changeRegisterHref(route: ChangeRegisterRoute): string {
  return hrefForViewSearch(buildChangeRegisterSearch(route));
}

export function changePeekHref(route: ChangeRegisterRoute, changeId: string): string {
  return changeRegisterHref({ ...route, peekId: changeId });
}

export function parseChangeRecordTab(search: string): ChangeRecordTab {
  const tab = new URLSearchParams(search).get("tab");
  return tab !== null && (CHANGE_RECORD_TABS as readonly string[]).includes(tab)
    ? (tab as ChangeRecordTab)
    : "overview";
}

export function buildChangeRecordSearch(
  changeId: string,
  tab: ChangeRecordTab,
  register: Omit<ChangeRegisterRoute, "peekId">,
): string {
  const params = new URLSearchParams({ view: "changes", changeId });
  if (tab !== "overview") params.set("tab", tab);
  if (register.q.trim()) params.set("q", register.q);
  if (register.from) params.set("from", register.from);
  if (register.to) params.set("to", register.to);
  if (register.state) params.set("state", register.state);
  if (register.type) params.set("type", register.type);
  if (register.category) params.set("category", register.category);
  if (register.source) params.set("source", register.source);
  display.write(params, register);
  setPaging(params, register);
  return `?${params}`;
}

export function changeRecordHref(
  changeId: string,
  tab: ChangeRecordTab = "overview",
  register?: Omit<ChangeRegisterRoute, "peekId">,
): string {
  const preserved: Omit<ChangeRegisterRoute, "peekId"> = register ?? {
    q: "",
    from: "",
    to: "",
    state: null,
    type: null,
    category: null,
    source: null,
    sort: DEFAULT_CHANGE_SORT,
    after: null,
    page: 1,
  };
  return hrefForViewSearch(buildChangeRecordSearch(changeId, tab, preserved));
}

export function hasActiveChangeFilters(route: Pick<ChangeRegisterRoute, "q" | "from" | "to" | "state" | "type" | "category" | "source">): boolean {
  return Boolean(
    route.q.trim()
    || route.from
    || route.to
    || route.state
    || route.type
    || route.category
    || route.source,
  );
}
