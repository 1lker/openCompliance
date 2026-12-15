import { hrefForViewSearch, workspaceHref } from "../routes/paths";

export const VIEW = "hipaa-risk-assessment";
/** The view search key that names the assessment a record page shows (`/frameworks/hipaa/risk-assessment/<id>`). */
export const ASSESSMENT_SEARCH_KEY = "assessment";

export type RecordTab = "safeguards" | "threats" | "versions";
export type RecordPeek = { kind: "safeguard"; id: string } | { kind: "threat"; key: string };

export type RecordRoute = {
  tab: RecordTab;
  /** A version opened by number; null shows the newest version. */
  version: number | null;
  peek: RecordPeek | null;
};

const TABS: readonly RecordTab[] = ["safeguards", "threats", "versions"];

function parseVersion(value: string | null): number | null {
  if (value === null || !/^[1-9][0-9]{0,8}$/.test(value)) return null;
  return Number(value);
}

function parsePeek(value: string | null): RecordPeek | null {
  if (!value) return null;
  const split = value.indexOf(":");
  if (split <= 0 || split === value.length - 1) return null;
  const kind = value.slice(0, split);
  const ref = value.slice(split + 1);
  if (kind === "safeguard") return { kind, id: ref };
  if (kind === "threat") return { kind, key: ref };
  return null;
}

function peekValue(peek: RecordPeek): string {
  return peek.kind === "safeguard" ? `safeguard:${peek.id}` : `threat:${peek.key}`;
}

export function parseRecordRoute(search: string): RecordRoute {
  const params = new URLSearchParams(search);
  const tab = params.get("tab");
  return {
    tab: TABS.includes(tab as RecordTab) ? tab as RecordTab : "safeguards",
    version: parseVersion(params.get("version")),
    peek: parsePeek(params.get("peek")),
  };
}

export function buildRecordSearch(id: string, route: Partial<RecordRoute> = {}): string {
  const params = new URLSearchParams({ view: VIEW, [ASSESSMENT_SEARCH_KEY]: id });
  if (route.tab && route.tab !== "safeguards") params.set("tab", route.tab);
  if (route.version != null) params.set("version", String(route.version));
  if (route.peek) params.set("peek", peekValue(route.peek));
  return `?${params}`;
}

export function recordHref(id: string, route: Partial<RecordRoute> = {}): string {
  return hrefForViewSearch(buildRecordSearch(id, route));
}

export function registerHref(): string {
  return workspaceHref(VIEW);
}
