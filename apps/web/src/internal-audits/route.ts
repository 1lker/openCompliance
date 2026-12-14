import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import type { GovernanceSection } from "./types";

export type AuditRecordTab = "overview" | "findings" | "history";
export type ReviewRecordTab = "inputs" | "decisions" | "history";
export type NonconformityRecordTab = "details" | "effectiveness" | "history";

export type PeekTarget =
  | { kind: "audit"; id: string }
  | { kind: "review"; id: string }
  | { kind: "nonconformity"; id: string };

export type GovernanceRoute = {
  section: GovernanceSection;
  auditId: string | null;
  reviewId: string | null;
  nonconformityId: string | null;
  revision: number | null;
  engagementId: string | null;
  peek: PeekTarget | null;
  tab: string | null;
  status: string[];
  source: string[];
  q: string;
  page: number;
  before: string | null;
  createKind: string | null;
  /** PREVIEW (catalog 16): Corrective actions as a list (default) or as a board by status. */
  layout: "list" | "board";
};

export type RecordHrefOptions<Tab extends string> = {
  tab?: Tab;
  revision?: number;
  engagementId?: string;
};

const SECTIONS: readonly GovernanceSection[] = ["audits", "reviews", "corrective-actions"];

function parseSection(raw: string | null): GovernanceSection {
  return SECTIONS.includes(raw as GovernanceSection) ? (raw as GovernanceSection) : "audits";
}

function parsePositiveInt(raw: string | null): number | null {
  if (!raw || !/^[1-9][0-9]*$/.test(raw)) return null;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

function parsePeek(raw: string | null): PeekTarget | null {
  if (!raw) return null;
  const separator = raw.indexOf(":");
  if (separator <= 0) return null;
  const kind = raw.slice(0, separator);
  const id = raw.slice(separator + 1);
  if (!/^[1-9][0-9]*$/.test(id)) return null;
  if (kind === "audit" || kind === "review" || kind === "nonconformity") {
    return { kind, id };
  }
  return null;
}

function parseMultiParam(params: URLSearchParams, key: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of params.getAll(key)) {
    for (const part of raw.split(",")) {
      const trimmed = part.trim();
      if (trimmed && !seen.has(trimmed)) {
        seen.add(trimmed);
        out.push(trimmed);
      }
    }
  }
  return out;
}

export function parseGovernanceRoute(search: string): GovernanceRoute {
  const params = new URLSearchParams(search);
  const auditId = params.get("audit");
  const reviewId = params.get("review");
  const nonconformityId = params.get("nonconformity");
  const section = nonconformityId
    ? "corrective-actions"
    : reviewId
      ? "reviews"
      : auditId
        ? "audits"
        : parseSection(params.get("section"));
  const rawEngagementId = params.get("engagementId")?.trim() ?? "";
  return {
    section,
    auditId,
    reviewId,
    nonconformityId,
    revision: parsePositiveInt(params.get("revision")),
    engagementId: rawEngagementId || null,
    peek: parsePeek(params.get("peek")),
    tab: params.get("tab"),
    status: parseMultiParam(params, "status"),
    source: parseMultiParam(params, "source"),
    q: params.get("q") ?? "",
    page: parsePositiveInt(params.get("page")) ?? 1,
    before: params.get("before"),
    createKind: params.get("new"),
    layout: params.get("layout") === "board" ? "board" : "list",
  };
}

export function buildGovernanceSearch(route: GovernanceRoute): string {
  const params = new URLSearchParams({ view: "internal-audits" });
  if (route.auditId) {
    params.set("audit", route.auditId);
    if (route.revision !== null) params.set("revision", String(route.revision));
    if (route.engagementId) params.set("engagementId", route.engagementId);
    if (route.tab && route.tab !== "overview") params.set("tab", route.tab);
    return `?${params}`;
  }
  if (route.reviewId) {
    params.set("review", route.reviewId);
    if (route.revision !== null) params.set("revision", String(route.revision));
    if (route.engagementId) params.set("engagementId", route.engagementId);
    if (route.tab && route.tab !== "inputs") params.set("tab", route.tab);
    return `?${params}`;
  }
  if (route.nonconformityId) {
    params.set("nonconformity", route.nonconformityId);
    if (route.revision !== null) params.set("revision", String(route.revision));
    if (route.engagementId) params.set("engagementId", route.engagementId);
    if (route.tab && route.tab !== "details") params.set("tab", route.tab);
    return `?${params}`;
  }
  if (route.section !== "audits") params.set("section", route.section);
  for (const status of route.status) params.append("status", status);
  if (route.section === "corrective-actions") {
    for (const source of route.source) params.append("source", source);
  }
  if (route.q) params.set("q", route.q);
  if (route.page > 1) params.set("page", String(route.page));
  if (route.peek) params.set("peek", `${route.peek.kind}:${route.peek.id}`);
  if (route.createKind) params.set("new", route.createKind);
  if (route.section === "corrective-actions" && route.layout === "board") params.set("layout", "board");
  return `?${params}`;
}

export function governanceHref(route: Partial<GovernanceRoute>): string {
  return hrefForViewSearch(buildGovernanceSearch({
    section: "audits",
    auditId: null,
    reviewId: null,
    nonconformityId: null,
    revision: null,
    engagementId: null,
    peek: null,
    tab: null,
    status: [],
    source: [],
    q: "",
    page: 1,
    before: null,
    createKind: null,
    layout: "list",
    ...route,
  }));
}

function buildRecordHref<Tab extends string>(
  key: "audit" | "review" | "nonconformity",
  id: string,
  defaultTab: Tab,
  tabOrOptions?: Tab | RecordHrefOptions<Tab>,
): string {
  const options: RecordHrefOptions<Tab> = typeof tabOrOptions === "string"
    ? { tab: tabOrOptions }
    : (tabOrOptions ?? {});
  const params: Record<string, string> = { [key]: id };
  if (options.revision !== undefined) params.revision = String(options.revision);
  if (options.engagementId) params.engagementId = options.engagementId;
  if (options.tab && options.tab !== defaultTab) params.tab = options.tab;
  return workspaceHref("internal-audits", params);
}

export function internalAuditHref(id: string, tabOrOptions?: AuditRecordTab | RecordHrefOptions<AuditRecordTab>): string {
  return buildRecordHref("audit", id, "overview", tabOrOptions);
}

export function managementReviewHref(id: string, tabOrOptions?: ReviewRecordTab | RecordHrefOptions<ReviewRecordTab>): string {
  return buildRecordHref("review", id, "inputs", tabOrOptions);
}

export function nonconformityHref(
  id: string,
  tabOrOptions?: NonconformityRecordTab | RecordHrefOptions<NonconformityRecordTab>,
): string {
  return buildRecordHref("nonconformity", id, "details", tabOrOptions);
}
