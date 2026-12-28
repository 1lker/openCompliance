import { workspaceHref } from "../routes/paths";
import { TITLE_MAX } from "../shared/limits";
import { parsePageParam } from "../shared/pageParam";
import type { AccountFilter } from "./accountsTransport";
import type { DeviceFilter } from "./devicesTransport";
import { ACCOUNT_FILTERS, DEVICE_FILTERS, SOURCE_VIEWS } from "./listFilters";
import type { SourceView } from "./sourceTransport";
import type { PeopleQuery, PeopleStatus } from "./transport";

export type PeopleTab = "people" | "devices" | "org-chart" | "trainings" | "new-hires" | "leavers" | "source" | "accounts";

const TABS: readonly PeopleTab[] = ["people", "devices", "org-chart", "trainings", "new-hires", "leavers", "source", "accounts"];

export function isPeopleTab(value: string | null): value is PeopleTab {
  return TABS.includes(value as PeopleTab);
}

/** Which leavers the Leavers tab lists, by end date, or which new hires the New hires tab lists, by start date. */
export type LeaverPeriod = "all" | "90d" | "12m" | "year" | "last_year";
/** Which leavers the Leavers tab lists, by where their access removal stands. */
export type LeaverStateFilter = "all" | "unresolved" | "overdue" | "late" | "open" | "on_time" | "nothing_to_check";

/** Which new hires the New hires tab lists, by where their checklist stands. */
export type NewHireStateFilter = "all" | "unfinished" | "overdue" | "completed" | "left";

const PERIODS: readonly LeaverPeriod[] = ["all", "90d", "12m", "year", "last_year"];
/** The address's `show` for the leavers the HR system lists as active. */
const HR_ACTIVE = "hr_active";

const LEAVER_STATES: readonly LeaverStateFilter[] = ["all", "unresolved", "overdue", "late", "open", "on_time", "nothing_to_check"];

const NEW_HIRE_STATES: readonly NewHireStateFilter[] = ["all", "unfinished", "overdue", "completed", "left"];

export function isLeaverPeriod(value: string | null): value is LeaverPeriod {
  return PERIODS.includes(value as LeaverPeriod);
}

export function isLeaverState(value: string | null): value is LeaverStateFilter {
  return LEAVER_STATES.includes(value as LeaverStateFilter);
}

export function isNewHireState(value: string | null): value is NewHireStateFilter {
  return NEW_HIRE_STATES.includes(value as NewHireStateFilter);
}

/**
 * The People page's URL state: the tab, the people filters and page, and the record open in the peek
 * (`?peek=<person id>` on People, `?peek=<account id>` on Accounts, or the ID of an entry of its history with `?month=`, `?peek=<provider>:<device id>` on Devices, `?peek=<training id>` on Trainings,
 * `?peek=<new hire id>` on New hires, `?peek=<departure id>` on Leavers), the Devices tab's standing, what the Accounts tab shows and of which system, the period and state of the New hires and Leavers tabs, and which of the
 * directory's accounts the Source tab lists (null: what needs an answer, else the people).
 */
export type PeopleRoute = PeopleQuery & {
  tab: PeopleTab;
  peek: string | null;
  period: LeaverPeriod;
  leaverState: LeaverStateFilter;
  newHireState: NewHireStateFilter;
  standing: DeviceFilter;
  accounts: SourceView | null;
  show: AccountFilter;
  system: string | null;
  /** The past month the Accounts tab is about, such as `2026-05`; null for now. */
  month: string | null;
};

const ID = /^[1-9][0-9]{0,18}$/;
const SYSTEM = /^[a-z0-9_]{1,40}$/;
const MONTH = /^20[0-9]{2}-(0[1-9]|1[0-2])$/;
const DEVICE_KEY = /^[a-z_]{1,40}:\S{1,256}$/;

export function parsePeopleRoute(search: string): PeopleRoute {
  const params = new URLSearchParams(search);
  const status = params.get("status");
  const group = params.get("group");
  const peek = params.get("peek");
  const tab = params.get("tab");
  const period = params.get("period");
  const state = params.get("state");
  const standing = params.get("standing");
  const accounts = params.get("accounts");
  const show = params.get("show");
  const system = params.get("system");
  const month = params.get("month");
  const parsedTab = isPeopleTab(tab) ? tab : "people";
  return {
    tab: parsedTab,
    period: isLeaverPeriod(period) ? period : "all",
    leaverState: parsedTab === "leavers" && isLeaverState(state) ? state : "all",
    newHireState: parsedTab === "new-hires" && isNewHireState(state) ? state : "all",
    standing: DEVICE_FILTERS.includes(standing as DeviceFilter) ? standing as DeviceFilter : "all",
    accounts: SOURCE_VIEWS.includes(accounts as SourceView) ? accounts as SourceView : null,
    show: ACCOUNT_FILTERS.includes(show as AccountFilter) ? show as AccountFilter : "open",
    system: system && SYSTEM.test(system) ? system : null,
    month: month && MONTH.test(month) ? month : null,
    q: (params.get("q") ?? "").slice(0, TITLE_MAX),
    status: status === "left" || status === "all" ? status : "active",
    overdue: params.get("overdue") === "true",
    hrActive: parsedTab === "people" && show === HR_ACTIVE,
    group: group && ID.test(group) ? group : null,
    page: parsePageParam(params.get("page")),
    peek: peek && (parsedTab === "devices" ? DEVICE_KEY : ID).test(peek) ? peek : null,
  };
}

function params(next: Partial<PeopleRoute>): Record<string, string> {
  const result: Record<string, string> = {};
  if (next.tab && next.tab !== "people") result.tab = next.tab;
  if ((next.tab === "leavers" || next.tab === "new-hires") && next.period && next.period !== "all") result.period = next.period;
  if (next.tab === "leavers" && next.leaverState && next.leaverState !== "all") result.state = next.leaverState;
  if (next.tab === "new-hires" && next.newHireState && next.newHireState !== "all") result.state = next.newHireState;
  if (next.tab === "devices" && next.standing && next.standing !== "all") result.standing = next.standing;
  if (next.tab === "accounts" && next.show && next.show !== "open") result.show = next.show;
  if (next.tab === "accounts" && next.system) result.system = next.system;
  if (next.tab === "accounts" && next.month) result.month = next.month;
  if (next.tab === "source" && next.accounts) result.accounts = next.accounts;
  if (next.q?.trim()) result.q = next.q.trim();
  if (next.status && next.status !== "active") result.status = next.status;
  if (next.overdue) result.overdue = "true";
  if ((next.tab ?? "people") === "people" && next.hrActive) result.show = HR_ACTIVE;
  if (next.group) result.group = next.group;
  if (next.page && next.page > 1) result.page = String(next.page);
  if (next.peek) result.peek = next.peek;
  return result;
}

/** A `?view=people` search for in-place navigation. */
export function peopleSearch(next: Partial<PeopleRoute>): string {
  return `?${new URLSearchParams({ view: "people", ...params(next) })}`;
}

/** A linkable `/people` path for `<a href>`. */
export function peopleHref(next: Partial<PeopleRoute> = {}): string {
  return workspaceHref("people", params(next));
}

export function isPeopleStatus(value: string): value is PeopleStatus {
  return value === "active" || value === "left" || value === "all";
}

/** The person whose own page the address names, or null for the People tabs. */
export function personRecordId(search: string): string | null {
  return new URLSearchParams(search).get("person");
}

export function personRecordHref(personId: string): string {
  return workspaceHref("people", { person: personId });
}
