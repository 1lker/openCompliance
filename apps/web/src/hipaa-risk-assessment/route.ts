import { hrefForViewSearch, workspaceHref } from "../routes/paths";

export const VIEW = "hipaa-risk-assessment";
/** The view search key that names the assessment a record page shows (`/frameworks/hipaa/risk-assessment/<id>`). */
export const ASSESSMENT_SEARCH_KEY = "assessment";

/** The shipped HIPAA Security Rule pack, whose framework page lists the assessments on its Risk assessment tab. */
export const HIPAA_PACK_ID = "shipped/hipaa-security-rule/45cfr164c-2020";
export const HIPAA_PACK_NAME = "HIPAA Security Rule";
/** The framework page's tab (`/frameworks?pack=<HIPAA pack>&tab=risk-assessment`) that lists the assessments. */
export const RISK_ASSESSMENT_TAB = "risk-assessment";

/** True for the shipped HIPAA Security Rule pack, in any edition: its framework page has the Risk assessment tab. */
export function isHipaaPack(pack: { origin: string; framework: string }): boolean {
  return pack.origin === "shipped" && pack.framework === "hipaa-security-rule";
}

export type RecordTab = "safeguards" | "threats" | "versions";
export type RecordPeek = { kind: "safeguard"; id: string } | { kind: "threat"; key: string };
/** Safeguards by answer: every one, the ones without an answer, or the ones answered as partly or not implemented. */
export type AnswerFilter = "all" | "unanswered" | "gaps";
/** Threats by rating: every one, the ones without a rating, or the ones rated as a high risk. */
export type RatingFilter = "all" | "unrated" | "high";

export type RecordRoute = {
  tab: RecordTab;
  /** A version opened by number; null shows the newest version. */
  version: number | null;
  peek: RecordPeek | null;
  answer: AnswerFilter;
  rating: RatingFilter;
};

const TABS: readonly RecordTab[] = ["safeguards", "threats", "versions"];
export const ANSWER_FILTERS: readonly AnswerFilter[] = ["all", "unanswered", "gaps"];
export const RATING_FILTERS: readonly RatingFilter[] = ["all", "unrated", "high"];

export function isAnswerFilter(value: string | null): value is AnswerFilter {
  return ANSWER_FILTERS.includes(value as AnswerFilter);
}

export function isRatingFilter(value: string | null): value is RatingFilter {
  return RATING_FILTERS.includes(value as RatingFilter);
}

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
  const answer = params.get("answer");
  const rating = params.get("rating");
  return {
    tab: TABS.includes(tab as RecordTab) ? tab as RecordTab : "safeguards",
    version: parseVersion(params.get("version")),
    peek: parsePeek(params.get("peek")),
    answer: isAnswerFilter(answer) ? answer : "all",
    rating: isRatingFilter(rating) ? rating : "all",
  };
}

export function buildRecordSearch(id: string, route: Partial<RecordRoute> = {}): string {
  const params = new URLSearchParams({ view: VIEW, [ASSESSMENT_SEARCH_KEY]: id });
  if (route.tab && route.tab !== "safeguards") params.set("tab", route.tab);
  if (route.version != null) params.set("version", String(route.version));
  if (route.peek) params.set("peek", peekValue(route.peek));
  if (route.answer && route.answer !== "all") params.set("answer", route.answer);
  if (route.rating && route.rating !== "all") params.set("rating", route.rating);
  return `?${params}`;
}

export function recordHref(id: string, route: Partial<RecordRoute> = {}): string {
  return hrefForViewSearch(buildRecordSearch(id, route));
}

/** The Risk assessment tab of a HIPAA Security Rule pack's framework page (`packId` as `packKey` writes it). */
export function riskAssessmentTabHref(packId: string): string {
  return workspaceHref("frameworks", { pack: packId, tab: RISK_ASSESSMENT_TAB });
}

/** The assessments: the Risk assessment tab of the HIPAA Security Rule page. */
export function registerHref(): string {
  return riskAssessmentTabHref(HIPAA_PACK_ID);
}

/** The HIPAA Security Rule page as it opens. */
export function hipaaPackHref(): string {
  return workspaceHref("frameworks", { pack: HIPAA_PACK_ID });
}
