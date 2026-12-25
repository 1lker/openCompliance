import { hrefForViewSearch, viewSearchForLocation } from "../routes/paths";
import { isRecord } from "../shared/decoders";
import { parseView } from "./selectors";

const PEEK_ORIGIN_STATE_KEY = "ocPeekOrigin";
const CANONICAL_BASE_ORIGIN = "https://open-compliance.invalid";
const ISO27001_PACK_ID = "shipped/iso-iec-27001/2022";
const FRAMEWORK_REQUIREMENT_TREE_PARAMS: readonly string[] = [
  "requirement",
  "missing",
  "period",
  "q",
  "state",
  "baseline",
  "level",
  "riskClass",
  "role",
  "specificationType",
  "appliesFrom",
];

function hasFrameworkRequirementTreeParam(params: URLSearchParams): boolean {
  return FRAMEWORK_REQUIREMENT_TREE_PARAMS.some((key) => {
    const value = params.get(key);
    return value !== null && value.length > 0;
  });
}

function trimTrailingSlash(pathname: string): string {
  return pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
}

const MULTI_VALUE_PARAMS: Partial<Record<string, readonly string[]>> = {
  vendors: ["status", "tier", "owner"],
  tests: ["provider", "status", "framework"],
  incidents: ["kind", "severity", "state"],
  findings: ["status"],
  activity: ["actor", "kind"],
  "internal-audits": ["status", "source"],
};

function deleteDefaultParam(params: URLSearchParams, key: string, defaultValue: string): void {
  const values = params.getAll(key);
  if (values.length === 1 && values[0] === defaultValue) {
    params.delete(key);
  }
}

function normalizeCursorImpliedPage(params: URLSearchParams, cursorKey: "after" | "before"): void {
  if (params.get(cursorKey)?.trim() && !params.has("page")) {
    params.set("page", "2");
  }
}

function normalizeMultiValueParam(params: URLSearchParams, key: string): void {
  if (!params.has(key)) return;
  const seen = new Set<string>();
  for (const raw of params.getAll(key)) {
    for (const part of raw.split(",")) {
      const value = part.trim();
      if (value.length > 0) seen.add(value);
    }
  }
  params.delete(key);
  for (const value of [...seen].sort()) {
    params.append(key, value);
  }
}

/** True when two URL pathnames refer to the same route path (ignoring trailing slashes). */
export function samePathname(a: string, b: string): boolean {
  return trimTrailingSlash(a) === trimTrailingSlash(b);
}

/** Converts a workspace location (`pathname`, `search`) to its canonical view search string. */
export function locationViewSearch(location: { pathname: string; search: string }): string {
  return viewSearchForLocation(location.pathname, location.search);
}

/** Resolves a view search string through its path route back into canonical view search form. */
export function canonicalViewSearch(search: string): string {
  const origin = typeof window !== "undefined" ? window.location.origin : CANONICAL_BASE_ORIGIN;
  const destination = new URL(hrefForViewSearch(search), origin);
  return viewSearchForLocation(destination.pathname, destination.search);
}

/**
 * Classifies whether `canonicalSearch` currently has an open record peek and returns the
 * underlying list search with all active peek parameter(s) stripped.
 *
 * Recognizes every record-peek parameter shape in Open Compliance:
 * - `peek` (standard list-plus-peek registers)
 * - `connector` on `connector-coverage` (legacy connector-coverage peek param)
 * - `entry` on `program-scope`
 * - `document` on `evidence` (`section=documents`) and `trust-center`
 * - `finding` on `prowler-scans`
 * - `entry`, `snapshot`, `risk` on `iso27001-isms`
 * - `requirement` on a framework, unless a control peek sits above it
 */
export function listSearchWithoutPeek(canonicalSearch: string): { hasPeek: boolean; listSearch: string } {
  const params = new URLSearchParams(canonicalSearch);
  const view = parseView(canonicalSearch);
  let hasPeek = false;

  if (view === "frameworks" && params.has("pack") && params.has("requirement") && !params.has("peek")) {
    hasPeek = true;
    params.delete("requirement");
  }
  if (params.has("peek")) {
    hasPeek = true;
    params.delete("peek");
    if (view === "frameworks" && params.get("section") === "clauses") params.delete("historyPage");
  }
  if (view === "connector-coverage" && params.has("connector")) {
    hasPeek = true;
    params.delete("connector");
  }
  if (view === "program-scope" && params.has("entry")) {
    hasPeek = true;
    params.delete("entry");
  }
  if (((view === "evidence" && params.get("section") === "documents") || view === "trust-center") && params.has("document")) {
    hasPeek = true;
    params.delete("document");
  }
  if (view === "prowler-scans" && params.has("finding")) {
    hasPeek = true;
    params.delete("finding");
  }
  if (view === "iso27001-isms" || (view === "frameworks" && Boolean(params.get("pack")))) {
    for (const key of ["entry", "snapshot", "risk"] as const) {
      if (params.has(key)) {
        hasPeek = true;
        params.delete(key);
      }
    }
  }

  if (!hasPeek) return { hasPeek: false, listSearch: canonicalSearch };
  const query = params.toString();
  return { hasPeek: true, listSearch: canonicalViewSearch(query ? `?${query}` : "") };
}

/**
 * The list a peek opened from, as the peek's own address names it. Opening a requirement from a framework's list of what
 * is missing drops `missing`, and `period` too, because a requirement is judged today; on ISO 27001 it also drops the
 * `section` that choosing a period had added. Any other list, or a control opened over that same list, comes back as
 * it is.
 */
export function listSearchAsPeekNamesIt(canonicalListSearch: string, canonicalPeekSearch: string): string {
  const list = new URLSearchParams(canonicalListSearch);
  const peek = new URLSearchParams(canonicalPeekSearch);
  if (parseView(canonicalListSearch) !== "frameworks" || !list.has("missing") || list.has("requirement")) return canonicalListSearch;
  if (!peek.has("requirement") || peek.has("missing")) return canonicalListSearch;
  list.delete("missing");
  if (!peek.has("period")) list.delete("period");
  if (!peek.has("section") && list.get("section") === "requirements") list.delete("section");
  return canonicalViewSearch(`?${list.toString()}`);
}

/**
 * Produces a deterministic comparison key for a list search string: strips default-equivalent
 * query parameters (`show=active` on `program-scope`, `page=1` on paginated registers,
 * `status=all` on `trust-center`, `status=active` on `processing-activities`,
 * `section=audits` on `internal-audits`, `section=overview` on `iso27001-isms`, `list=all` on
 * `vendors`, `mode=incidents` on `incidents`, `sort=newest` on `controls`, `reads=exclude` on
 * `activity`), normalizes comma-separated vs repeated multi-value facet parameters, and sorts
 * `[key, value]` pairs lexicographically so parameter encoding or order never breaks peek origin
 * matching.
 */
export function normalizedSearchKey(search: string): string {
  const canonical = canonicalViewSearch(search);
  const params = new URLSearchParams(canonical);
  const view = parseView(canonical);

  if (view === "program-scope") deleteDefaultParam(params, "show", "active");
  if (view === "trust-center") deleteDefaultParam(params, "status", "all");
  if (view === "processing-activities") deleteDefaultParam(params, "status", "active");
  if (view === "internal-audits") deleteDefaultParam(params, "section", "audits");
  if (view === "engagements") deleteDefaultParam(params, "section", "overview");
  if (view === "iso27001-isms") deleteDefaultParam(params, "section", "overview");
  if (view === "frameworks") {
    deleteDefaultParam(params, "tab", "requirements");
    if (params.get("pack") === ISO27001_PACK_ID) {
      deleteDefaultParam(params, "section", hasFrameworkRequirementTreeParam(params) ? "requirements" : "overview");
    }
  }
  if (view === "vendors") deleteDefaultParam(params, "list", "all");
  if (view === "incidents") deleteDefaultParam(params, "mode", "incidents");
  if (view === "controls") deleteDefaultParam(params, "sort", "newest");
  if (view === "activity") deleteDefaultParam(params, "reads", "exclude");
  if (
    view === "tests"
    || view === "controls"
    || view === "changes"
    || view === "vulnerabilities"
    || view === "processing-activities"
    || view === "internal-audits"
  ) {
    deleteDefaultParam(params, "page", "1");
  }
  if (view === "changes") normalizeCursorImpliedPage(params, "after");
  if (view === "vulnerabilities" || view === "processing-activities") {
    normalizeCursorImpliedPage(params, "before");
  }

  const multiKeys = MULTI_VALUE_PARAMS[view];
  if (multiKeys) {
    for (const key of multiKeys) normalizeMultiValueParam(params, key);
  }

  const entries = [...params.entries()].sort((a, b) => {
    if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
    if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
    return 0;
  });
  return new URLSearchParams(entries).toString();
}

/** Reads the exact origin list search tagged on the current browser history entry, if any. */
export function readPeekOrigin(): string | null {
  if (typeof window === "undefined") return null;
  const state: unknown = window.history.state;
  if (!isRecord(state)) return null;
  const origin = state[PEEK_ORIGIN_STATE_KEY];
  return typeof origin === "string" ? origin : null;
}

/**
 * Stamps `ocPeekOrigin` onto the current browser history entry while preserving all existing
 * TanStack Router state fields (`__TSR_index`, `key`, etc.) and passing the explicit current URL.
 */
export function writePeekOrigin(origin: string): void {
  if (typeof window === "undefined") return;
  const current: unknown = window.history.state;
  if (isRecord(current) && current[PEEK_ORIGIN_STATE_KEY] === origin) return;
  const next: Record<string, unknown> = isRecord(current)
    ? { ...current, [PEEK_ORIGIN_STATE_KEY]: origin }
    : { [PEEK_ORIGIN_STATE_KEY]: origin };
  const url = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  window.history.replaceState(next, "", url);
}
