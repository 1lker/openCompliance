import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { parsePageParam } from "../shared/pageParam";

/** The sections of a risk record page, kept in the URL's `tab` parameter. */
export type RiskTab = "controls" | "exceptions" | "acceptance" | "details" | "history" | "comments";

export const RISK_TABS: readonly RiskTab[] = ["controls", "exceptions", "acceptance", "details", "history", "comments"];

/**
 * The register's two lists, kept in the URL's `list` parameter: open risks (the default, no parameter) and closed
 * ones (`list=closed`). A risk is closed from the moment someone closes it with a reason until it is reopened; every
 * other risk, accepted ones included, is open.
 */
export type RiskList = "open" | "closed";

export interface RiskRoute {
  /** Risk currently open in the side peek (`peek=risk:<id>`), when on the register list. */
  peekId: string | null;
  /** Linked control currently open in a side peek (`peek=control:<id>`), when on a risk record page. */
  peekControlId: string | null;
  /** Risk currently open as a full record page (`risk=<id>`). */
  riskId: string | null;
  /** Active section tab on the full risk record page. */
  tab: RiskTab;
  /** Search query (`q=<text>`) preserved between the register list and risk record pages. */
  q: string;
  /** The register list (`list=closed`, open when absent), preserved between the register list and risk record pages. */
  list: RiskList;
  /** The register's page (`page=<n>`, from 1), kept while a risk is open in the side peek. */
  page: number;
}

const RISK_PEEK_PREFIX = "risk:";
const CONTROL_PEEK_PREFIX = "control:";

function parsePrefixedId(raw: string | null, prefix: string): string | null {
  if (!raw || !raw.startsWith(prefix)) return null;
  const id = raw.slice(prefix.length);
  return isProgramRecordId(id) ? id : null;
}

/**
 * Parses the risk register URL state:
 * - `/risk-register` → register list of open risks
 * - `/risk-register?list=closed` → register list of closed risks
 * - `/risk-register?page=2` → the register list's second page
 * - `/risk-register?peek=risk:<id>` → register list with side peek open
 * - `/risk-register?risk=<id>&tab=<tab>` → full risk record page
 * - `/risk-register?risk=<id>&peek=control:<id>` → full risk record page with linked control peek open
 */
export function parseRiskRoute(search: string): RiskRoute {
  const params = new URLSearchParams(search);
  const rawRisk = params.get("risk");
  const riskId = rawRisk && isProgramRecordId(rawRisk) ? rawRisk : null;
  const rawPeek = params.get("peek");
  const peekId = riskId === null ? parsePrefixedId(rawPeek, RISK_PEEK_PREFIX) : null;
  const peekControlId = riskId !== null ? parsePrefixedId(rawPeek, CONTROL_PEEK_PREFIX) : null;
  const rawTab = params.get("tab");
  const tab: RiskTab = RISK_TABS.includes(rawTab as RiskTab) ? (rawTab as RiskTab) : "controls";
  const q = params.get("q") ?? "";
  const list: RiskList = params.get("list") === "closed" ? "closed" : "open";
  const page = riskId === null ? parsePageParam(params.get("page")) : 1;
  return { peekId, peekControlId, riskId, tab, q, list, page };
}

/** Builds a `?view=risk-register&...` search string for `onNavigateSearch`. */
export function buildRiskSearch(route: {
  peekId?: string | null;
  peekControlId?: string | null;
  riskId?: string | null;
  tab?: RiskTab;
  q?: string;
  list?: RiskList;
  page?: number;
}): string {
  const params = new URLSearchParams({ view: "risk-register" });
  const trimmed = route.q?.trim() ?? "";
  if (route.riskId) {
    params.set("risk", route.riskId);
    if (route.tab && route.tab !== "controls") params.set("tab", route.tab);
    if (trimmed) params.set("q", trimmed);
    if (route.list === "closed") params.set("list", "closed");
    if (route.peekControlId) {
      params.set("peek", `${CONTROL_PEEK_PREFIX}${route.peekControlId}`);
    }
  } else {
    if (trimmed) params.set("q", trimmed);
    if (route.list === "closed") params.set("list", "closed");
    if (route.page && route.page > 1) params.set("page", String(route.page));
    if (route.peekId) {
      params.set("peek", `${RISK_PEEK_PREFIX}${route.peekId}`);
    }
  }
  return `?${params}`;
}

/** Link to the risk register list, preserving any active search query and the open or closed list. */
export function riskListHref(q?: string, list: RiskList = "open"): string {
  const trimmed = q?.trim() ?? "";
  return trimmed || list === "closed"
    ? hrefForViewSearch(buildRiskSearch({ q: trimmed, list }))
    : workspaceHref("risk-register");
}

/** Link that opens a risk in the side peek over the register list. */
export function riskPeekHref(riskId: string, q?: string, list?: RiskList, page?: number): string {
  return hrefForViewSearch(buildRiskSearch({ peekId: riskId, q, list, page }));
}

/** Link that opens a risk's full record page, optionally at a named tab and preserving search query and list. */
export function riskRecordHref(riskId: string, tab: RiskTab = "controls", q?: string, list?: RiskList): string {
  return hrefForViewSearch(buildRiskSearch({ riskId, tab, q, list }));
}
