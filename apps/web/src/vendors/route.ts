import { listDisplay, type ListDisplay } from "../ui/listDisplay";
import { translate } from "./labels";
import { isValidMemberId } from "../assignment-members/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch } from "../routes/paths";
import type { VendorSort, VendorStatus, VendorTier, VendorView } from "./transport";

import { isSection, type SectionName } from "./sections";

export type VendorTab = "reviews" | "details" | "signals" | "history" | "comments";

/** The tier filter value for vendors whose tier questions have not been answered yet. */
export const NO_TIER = "none";
export type VendorTierFilter = VendorTier | typeof NO_TIER;

export const VENDOR_STATUSES: readonly VendorStatus[] = ["proposed", "approved", "in_use", "ended"];
export const VENDOR_TIER_FILTERS: readonly VendorTierFilter[] = ["high", "medium", "low", NO_TIER];

export const VENDOR_SORT_OPTIONS: { value: VendorSort; label: string }[] = [
  { value: "newest", get label() { return translate("newestFirst"); } },
  { value: "name_asc", get label() { return translate("nameAscending"); } },
  { value: "name_desc", get label() { return translate("nameDescending"); } },
  { value: "next_review_asc", get label() { return translate("reviewDueFirst"); } },
  { value: "next_review_desc", get label() { return translate("reviewDueLast"); } },
];

const display = listDisplay("tier", ["tier", "owner", "review", "certificate", "signals", "threads"]);

/** The page's lists: the register's two, and the vendors suggested for it, and the register of information of DORA. */
export type VendorListView = VendorView | "suggested" | "dora";
const LIST_VIEWS: readonly VendorListView[] = ["subprocessors", "suggested", "dora"];

export interface VendorRoute extends ListDisplay {
  view: VendorListView;
  search: string;
  status: VendorStatus[];
  tier: VendorTierFilter[];
  owner: string[];
  sort: VendorSort;
  /** Page number, from 1. */
  page: number;
  /** Vendor open in the side peek over the register list. */
  peekId: string | null;
  vendorId: string | null;
  tab: VendorTab;
  /** The part of the details tab a link names (`tab=agreements`): the tab opens at it. */
  section?: SectionName | null;
  /** True when viewing the vendor's full-page review questionnaire (`/vendors?vendor=<id>&tab=questionnaire`). */
  questionnaire: boolean;
  /** The remediation item of a finding to bring into view on the reviews tab. */
  item: string | null;
  /** A review linked from the risk register. */
  reviewId?: string | null;
}

const tabs: readonly VendorTab[] = ["reviews", "details", "signals", "history", "comments"];
const PEEK_PREFIX = "vendor:";

function listOf(params: URLSearchParams, key: string): string[] {
  const values = params.getAll(key).flatMap((entry) => entry.split(",")).filter(Boolean);
  return [...new Set(values)];
}

function parseSort(raw: string | null): VendorSort {
  return VENDOR_SORT_OPTIONS.find((option) => option.value === raw)?.value ?? "newest";
}

function parsePage(raw: string | null): number {
  if (!raw || !/^[1-9][0-9]{0,6}$/.test(raw)) return 1;
  return Number(raw);
}

function parsePeek(raw: string | null): string | null {
  if (!raw) return null;
  const id = raw.startsWith(PEEK_PREFIX) ? raw.slice(PEEK_PREFIX.length) : raw;
  return isProgramRecordId(id) ? id : null;
}

/**
 * The register's state lives in the URL:
 * `?view=vendors&list=subprocessors&q=mail&status=in_use&tier=high&owner=priya&sort=name_asc&page=2&peek=vendor:12`
 * or `?view=vendors&vendor=12&tab=history`; `item=41` opens the reviews at that remediation item.
 */
export function parseVendorRoute(search: string): VendorRoute {
  const params = new URLSearchParams(search);
  const rawTab = params.get("tab");
  const vendorId = params.get("vendor");
  const reviewId = params.get("review");
  const section = vendorId !== null && rawTab !== null && isSection(rawTab) ? rawTab : null;
  const questionnaire = vendorId !== null && rawTab === "questionnaire";
  const view = LIST_VIEWS.find((known) => known === params.get("list")) ?? "all";
  return {
    view,
    search: params.get("q") ?? "",
    status: view === "subprocessors"
      ? []
      : listOf(params, "status").filter((value): value is VendorStatus => VENDOR_STATUSES.includes(value as VendorStatus)),
    tier: listOf(params, "tier").filter((value): value is VendorTierFilter => VENDOR_TIER_FILTERS.includes(value as VendorTierFilter)),
    owner: listOf(params, "owner").filter(isValidMemberId),
    ...display.read(params),
    sort: parseSort(params.get("sort")),
    page: parsePage(params.get("page")),
    peekId: vendorId === null ? parsePeek(params.get("peek")) : null,
    vendorId,
    tab: section ? "details" : tabs.includes(rawTab as VendorTab) ? rawTab as VendorTab : "reviews",
    section,
    questionnaire,
    reviewId: !questionnaire && !params.get("item") && isProgramRecordId(reviewId) ? reviewId : null,
    item: questionnaire ? null : params.get("item"),
  };
}

export function buildVendorSearch(route: VendorRoute): string {
  const params = new URLSearchParams({ view: "vendors" });
  if (route.view !== "all") params.set("list", route.view);
  if (route.search) params.set("q", route.search);
  if (route.view !== "subprocessors" && route.status.length > 0) params.set("status", route.status.join(","));
  if (route.tier.length > 0) params.set("tier", route.tier.join(","));
  if (route.owner.length > 0) params.set("owner", route.owner.join(","));
  display.write(params, route);
  if (route.sort !== "newest") params.set("sort", route.sort);
  if (route.page > 1) params.set("page", String(route.page));
  if (route.vendorId !== null) {
    params.set("vendor", route.vendorId);
    if (route.questionnaire) params.set("tab", "questionnaire");
    else if (route.section) params.set("tab", route.section);
    else if (route.tab !== "reviews") params.set("tab", route.tab);
    else if (route.item) params.set("item", route.item);
    else if (route.reviewId) params.set("review", route.reviewId);
  } else if (route.peekId) {
    params.set("peek", `${PEEK_PREFIX}${route.peekId}`);
  }
  return `?${params}`;
}

/** URL of the vendors list with optional route changes applied. */
export function vendorListHref(route: VendorRoute, overrides: Partial<VendorRoute> = {}): string {
  return hrefForViewSearch(buildVendorSearch({ ...route, ...overrides, vendorId: null, questionnaire: false, item: null }));
}

/** URL that opens one vendor in the side peek while keeping the current list filters and page. */
export function vendorPeekHref(route: VendorRoute, id: string): string {
  return hrefForViewSearch(buildVendorSearch({ ...route, vendorId: null, peekId: id, questionnaire: false, item: null }));
}

/** URL of one vendor's full record page (optionally on a named tab), keeping list filters for the breadcrumb. */
export function vendorRecordHref(route: VendorRoute, id: string, tab: VendorTab = "reviews", section: SectionName | null = null): string {
  return hrefForViewSearch(buildVendorSearch({ ...route, peekId: null, vendorId: id, tab, section, questionnaire: false, item: null, reviewId: null }));
}

/** URL of one vendor's dedicated review questionnaire page, keeping list filters for the breadcrumb. */
export function vendorQuestionnaireHref(route: VendorRoute, id: string): string {
  return hrefForViewSearch(buildVendorSearch({ ...route, peekId: null, vendorId: id, tab: "reviews", questionnaire: true, item: null }));
}

/** URL of one vendor record, of one remediation item of its findings, or of one tab or one section of its details. */
export function vendorHref(id: string, item: string | null = null, place: VendorTab | SectionName = "reviews"): string {
  const section = isSection(place) ? place : null;
  return hrefForViewSearch(buildVendorSearch({
    view: "all", search: "", status: [], tier: [], owner: [], sort: "newest", page: 1, peekId: null,
    vendorId: id, tab: isSection(place) ? "details" : place, section, questionnaire: false, item,
  }));
}
