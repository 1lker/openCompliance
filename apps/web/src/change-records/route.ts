import { listDisplay, type ListDisplay } from "../ui/listDisplay";
import { hrefForViewSearch } from "../routes/paths";
import { CHANGE_CATEGORIES, CHANGE_SOURCES, CHANGE_STATES, CHANGE_TYPES, CHANGE_WORK, CHANGE_WORK_STATES } from "./constants";
import type { ChangeCategory, ChangeSort, ChangeSource, ChangeState, ChangeType, ChangeWork, ChangeWorkState } from "./types";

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
  /** With `state` approved: whose changes without a recorded implementation, as the row in My work counts them. */
  work: ChangeWork | null;
  /** The group of that row in My work. */
  workState: ChangeWorkState | null;
  sort: ChangeSort;
  /** Page number, from 1. */
  page: number;
  peekId: string | null;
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

function parsePage(value: string | null): number {
  if (!value || !/^[1-9][0-9]{0,6}$/.test(value)) return 1;
  return Number(value);
}

export function parseChangeRegisterRoute(search: string): ChangeRegisterRoute {
  const params = new URLSearchParams(search);
  const work = validEnum(params.get("work"), CHANGE_WORK);
  return {
    q: params.get("q") ?? "",
    from: validDate(params.get("from")),
    to: validDate(params.get("to")),
    state: validEnum(params.get("state"), CHANGE_STATES),
    type: validEnum(params.get("type"), CHANGE_TYPES),
    category: validEnum(params.get("category"), CHANGE_CATEGORIES),
    source: validEnum(params.get("source"), CHANGE_SOURCES),
    work,
    workState: work && validEnum(params.get("due"), CHANGE_WORK_STATES),
    ...display.read(params),
    sort: parseSort(params.get("sort")),
    page: parsePage(params.get("page")),
    peekId: parsePeekId(params.get("peek")),
  };
}

/** Sets a picked order and the page of a register route on search params. */
function setPaging(params: URLSearchParams, route: Pick<ChangeRegisterRoute, "sort" | "page">) {
  if (route.sort !== DEFAULT_CHANGE_SORT) params.set("sort", route.sort);
  if (route.page > 1) params.set("page", String(route.page));
}

function setWork(params: URLSearchParams, { work, workState }: Pick<ChangeRegisterRoute, "work" | "workState">) {
  if (work) params.set("work", work);
  if (work && workState) params.set("due", workState);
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
  setWork(params, route);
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
  setWork(params, register);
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
    work: null,
    workState: null,
    sort: DEFAULT_CHANGE_SORT,
    page: 1,
  };
  return hrefForViewSearch(buildChangeRecordSearch(changeId, tab, preserved));
}

export function hasActiveChangeFilters(route: Pick<ChangeRegisterRoute, "q" | "from" | "to" | "state" | "type" | "category" | "source" | "work">): boolean {
  return Boolean(
    route.q.trim()
    || route.from
    || route.to
    || route.state
    || route.type
    || route.category
    || route.source
    || route.work,
  );
}
