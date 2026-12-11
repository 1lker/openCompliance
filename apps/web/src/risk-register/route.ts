import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { TITLE_MAX } from "../shared/limits";

/** The sections of a risk record page, kept in the URL's `tab` parameter. */
export type RiskTab = "controls" | "exceptions" | "acceptance" | "details" | "history";

export const RISK_TABS: readonly RiskTab[] = ["controls", "exceptions", "acceptance", "details", "history"];

export interface RiskRoute {
  /** Risk currently open in the side peek (`peek=risk:<id>`), when on the register list. */
  peekId: string | null;
  /** Risk currently open as a full record page (`risk=<id>`). */
  riskId: string | null;
  /** Active section tab on the full risk record page. */
  tab: RiskTab;
  /** Search query (`q=<text>`) on the register list. */
  q: string;
}

const PEEK_PREFIX = "risk:";

function parsePeekId(raw: string | null): string | null {
  if (!raw || !raw.startsWith(PEEK_PREFIX)) return null;
  const id = raw.slice(PEEK_PREFIX.length);
  return isProgramRecordId(id) ? id : null;
}

/**
 * Parses the risk register URL state:
 * - `/risk-register` → register list
 * - `/risk-register?peek=risk:<id>` → register list with side peek open
 * - `/risk-register?risk=<id>&tab=<tab>` → full risk record page
 */
export function parseRiskRoute(search: string): RiskRoute {
  const params = new URLSearchParams(search);
  const rawRisk = params.get("risk");
  const riskId = rawRisk && isProgramRecordId(rawRisk) ? rawRisk : null;
  const peekId = riskId === null ? parsePeekId(params.get("peek")) : null;
  const rawTab = params.get("tab");
  const tab: RiskTab = RISK_TABS.includes(rawTab as RiskTab) ? (rawTab as RiskTab) : "controls";
  const q = riskId === null ? (params.get("q") ?? "") : "";
  return { peekId, riskId, tab, q };
}

/** Builds a `?view=risk-register&...` search string for `onNavigateSearch`. */
export function buildRiskSearch(route: { peekId?: string | null; riskId?: string | null; tab?: RiskTab; q?: string }): string {
  const params = new URLSearchParams({ view: "risk-register" });
  if (route.riskId) {
    params.set("risk", route.riskId);
    if (route.tab && route.tab !== "controls") params.set("tab", route.tab);
  } else {
    const trimmed = route.q?.trim() ?? "";
    if (trimmed) params.set("q", trimmed);
    if (route.peekId) {
      params.set("peek", `${PEEK_PREFIX}${route.peekId}`);
    }
  }
  return `?${params}`;
}

/** Caps search text at the API's `TITLE_MAX` character bound so pastes cannot trigger a 400 error. */
export function capRiskSearchQuery(value: string): string {
  const chars = [...value];
  return chars.length <= TITLE_MAX ? value : chars.slice(0, TITLE_MAX).join("");
}

/** Link to the risk register list. */
export function riskListHref(): string {
  return workspaceHref("risk-register");
}

/** Link that opens a risk in the side peek over the register list. */
export function riskPeekHref(riskId: string, q?: string): string {
  return hrefForViewSearch(buildRiskSearch({ peekId: riskId, q }));
}

/** Link that opens a risk's full record page, optionally at a named tab. */
export function riskRecordHref(riskId: string, tab: RiskTab = "controls"): string {
  return hrefForViewSearch(buildRiskSearch({ riskId, tab }));
}
