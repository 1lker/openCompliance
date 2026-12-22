import { hrefForViewSearch } from "../routes/paths";
import { listDisplay, type ListDisplay } from "../ui/listDisplay";
import { REGISTER_PAGE_SIZE } from "../shared/limits";

/**
 * Shipped tests per page, matching the API's standard register page size
 * (`apps/api/crates/controls/src/control_register.rs`, `PAGE_SIZE = 30`) and DESIGN.md 4.3.
 */
export const CATALOG_PAGE_SIZE = REGISTER_PAGE_SIZE;

export const TEST_TABS = ["runs", "details", "settings", "mappings"] as const;
export type TestTab = (typeof TEST_TABS)[number];

export const CATALOG_TABS = ["built-in", "custom"] as const;
export type CatalogTab = (typeof CATALOG_TABS)[number];

/** Reserved `framework` query value that shows every shipped framework in catalog rows instead of active ones only. */
export const ALL_FRAMEWORKS_PARAM = "all";

/** The `status` value of the Custom rules tab that lists its retired rules; no built-in test has it. */
const ARCHIVED_STATUS = "archived";

/** The `show` value that lists every built-in test, also those whose source is not connected. */
const SHOW_ALL = "all";

export const TEST_STATUS_VALUES = [
  "failed",
  "insufficient_evidence",
  "passed",
  "not_applicable",
  "not_run",
  "disabled",
] as const;
export type TestStatusFilter = (typeof TEST_STATUS_VALUES)[number];

const catalogDisplay = listDisplay("result", ["owner", "supports", "run"], true);
export type CatalogSort = "catalog" | "title" | "title_desc" | "provider" | "provider_desc";

export type CatalogFilters = ListDisplay & {
  sort: CatalogSort;
  q: string;
  provider: string[];
  status: TestStatusFilter[];
  framework: string[];
  allFrameworks: boolean;
  /** Only the tests this member owns (`owner=<member ID>`). */
  owner: string | null;
  /** Every built-in test is listed, also those that wait for their source to be connected (`show=all`). */
  showAll: boolean;
  /** The Custom rules tab lists the retired rules (`status=archived`) in place of the rules in use. */
  archived: boolean;
  page: number;
};

export const EMPTY_FILTERS: CatalogFilters = {
  sort: "catalog",
  q: "",
  provider: [],
  status: [],
  framework: [],
  allFrameworks: false,
  owner: null,
  showAll: false,
  archived: false,
  page: 1,
};

export type TestsRoute =
  | { kind: "record"; ruleId: string; tab: TestTab; filters: CatalogFilters }
  | { kind: "custom"; ruleId: string }
  | { kind: "catalog"; tab: CatalogTab | null; filters: CatalogFilters; peekRuleId: string | null };

const PEEK_PREFIX = "test:";
/** What the server starts the rule of every test built on connected data with. */
const CUSTOM_TEST_PREFIX = "custom.";

function listParam(params: URLSearchParams, key: string): string[] {
  const seen = new Set<string>();
  for (const raw of params.getAll(key)) {
    for (const part of raw.split(",")) {
      const value = part.trim();
      if (value) seen.add(value);
    }
  }
  return [...seen];
}

function parsePage(raw: string | null): number {
  if (!raw || !/^[1-9]\d*$/.test(raw)) return 1;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : 1;
}

function parsePeekRuleId(raw: string | null): string | null {
  if (!raw || !raw.startsWith(PEEK_PREFIX)) return null;
  const id = raw.slice(PEEK_PREFIX.length).trim();
  return id.length > 0 ? id : null;
}

function parseTab(raw: string | null): TestTab {
  return raw && (TEST_TABS as readonly string[]).includes(raw) ? (raw as TestTab) : "runs";
}

function parseCatalogTab(raw: string | null): CatalogTab | null {
  if (raw === "custom") return "custom";
  if (raw === "built-in") return "built-in";
  return null;
}

export function parseTestsRoute(search: string): TestsRoute {
  const params = new URLSearchParams(search);
  const rawFrameworks = listParam(params, "framework");
  const allFrameworks = rawFrameworks.includes(ALL_FRAMEWORKS_PARAM);
  const framework = rawFrameworks.filter((value) => value !== ALL_FRAMEWORKS_PARAM);
  const sort = params.get("sort");
  const page = parsePage(params.get("page"));
  const filters: CatalogFilters = {
    ...catalogDisplay.read(params),
    sort: sort === "title" || sort === "title_desc" || sort === "provider" || sort === "provider_desc" ? sort : "catalog",
    q: params.get("q") ?? "",
    provider: listParam(params, "provider"),
    status: listParam(params, "status").filter(
      (value): value is TestStatusFilter => (TEST_STATUS_VALUES as readonly string[]).includes(value),
    ),
    framework,
    allFrameworks,
    owner: params.get("owner")?.trim() || null,
    showAll: params.get("show") === SHOW_ALL,
    archived: listParam(params, "status").includes(ARCHIVED_STATUS),
    page,
  };
  // Older links to later pages without a status filter always open a flat list.
  if (page > 1 && !filters.status.length) filters.grouped = false;
  const ruleId = params.get("rule");
  // A test built on connected data is linked by its rule like any connector's test, and opens its own record.
  if (ruleId?.startsWith(CUSTOM_TEST_PREFIX)) return { kind: "custom", ruleId };
  if (ruleId) return { kind: "record", ruleId, tab: parseTab(params.get("tab")), filters };
  const customId = params.get("custom");
  if (customId) return { kind: "custom", ruleId: customId };
  return {
    kind: "catalog",
    tab: parseCatalogTab(params.get("tab")),
    filters,
    peekRuleId: parsePeekRuleId(params.get("peek")),
  };
}

function appendFilters(params: URLSearchParams, filters?: Partial<CatalogFilters>) {
  if (filters) catalogDisplay.write(params, filters);
  if (filters?.sort && filters.sort !== "catalog") params.set("sort", filters.sort);
  if (filters?.q) params.set("q", filters.q);
  for (const provider of filters?.provider ?? []) params.append("provider", provider);
  for (const status of filters?.status ?? []) params.append("status", status);
  if (filters?.archived) params.append("status", ARCHIVED_STATUS);
  if (filters?.allFrameworks) params.append("framework", ALL_FRAMEWORKS_PARAM);
  for (const framework of filters?.framework ?? []) {
    if (framework !== ALL_FRAMEWORKS_PARAM) params.append("framework", framework);
  }
  if (filters?.owner) params.set("owner", filters.owner);
  if (filters?.showAll) params.set("show", SHOW_ALL);
  if ((filters?.page ?? 1) > 1) params.set("page", String(filters!.page));
}

export function buildCatalogSearch(
  filters?: Partial<CatalogFilters>,
  peekRuleId?: string | null,
  tab?: CatalogTab | null,
): string {
  const params = new URLSearchParams({ view: "tests" });
  if (tab === "custom") params.set("tab", "custom");
  appendFilters(params, filters);
  if (peekRuleId) params.set("peek", `${PEEK_PREFIX}${peekRuleId}`);
  return `?${params}`;
}

export function buildTestRecordSearch(
  ruleId: string,
  tab: TestTab = "runs",
  filters?: Partial<CatalogFilters>,
): string {
  const params = new URLSearchParams({ view: "tests", rule: ruleId });
  if (tab !== "runs") params.set("tab", tab);
  appendFilters(params, filters);
  return `?${params}`;
}

export function catalogHref(
  filters?: Partial<CatalogFilters>,
  peekRuleId?: string | null,
  tab?: CatalogTab | null,
): string {
  return hrefForViewSearch(buildCatalogSearch(filters, peekRuleId, tab));
}

export function testRecordHref(
  ruleId: string,
  tab: TestTab = "runs",
  filters?: Partial<CatalogFilters>,
): string {
  return hrefForViewSearch(buildTestRecordSearch(ruleId, tab, filters));
}
