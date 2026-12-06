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
  peek: PeekTarget | null;
  tab: string | null;
  status: string;
  source: string;
  q: string;
  before: string | null;
  createKind: string | null;
};

const SECTIONS: readonly GovernanceSection[] = ["audits", "reviews", "corrective-actions"];

function parseSection(raw: string | null): GovernanceSection {
  return SECTIONS.includes(raw as GovernanceSection) ? (raw as GovernanceSection) : "audits";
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
  return {
    section,
    auditId,
    reviewId,
    nonconformityId,
    peek: parsePeek(params.get("peek")),
    tab: params.get("tab"),
    status: params.get("status") ?? "",
    source: params.get("source") ?? "",
    q: params.get("q") ?? "",
    before: params.get("before"),
    createKind: params.get("new"),
  };
}

export function buildGovernanceSearch(route: GovernanceRoute): string {
  const params = new URLSearchParams({ view: "internal-audits" });
  if (route.auditId) {
    params.set("audit", route.auditId);
    if (route.tab && route.tab !== "overview") params.set("tab", route.tab);
    return `?${params}`;
  }
  if (route.reviewId) {
    params.set("review", route.reviewId);
    if (route.tab && route.tab !== "inputs") params.set("tab", route.tab);
    return `?${params}`;
  }
  if (route.nonconformityId) {
    params.set("nonconformity", route.nonconformityId);
    if (route.tab && route.tab !== "details") params.set("tab", route.tab);
    return `?${params}`;
  }
  if (route.section !== "audits") params.set("section", route.section);
  if (route.status) params.set("status", route.status);
  if (route.source && route.section === "corrective-actions") params.set("source", route.source);
  if (route.q) params.set("q", route.q);
  if (route.before) params.set("before", route.before);
  if (route.peek) params.set("peek", `${route.peek.kind}:${route.peek.id}`);
  if (route.createKind) params.set("new", route.createKind);
  return `?${params}`;
}

export function governanceHref(route: Partial<GovernanceRoute>): string {
  return hrefForViewSearch(buildGovernanceSearch({
    section: "audits",
    auditId: null,
    reviewId: null,
    nonconformityId: null,
    peek: null,
    tab: null,
    status: "",
    source: "",
    q: "",
    before: null,
    createKind: null,
    ...route,
  }));
}

export function internalAuditHref(id: string, tab?: AuditRecordTab): string {
  return workspaceHref("internal-audits", tab && tab !== "overview" ? { audit: id, tab } : { audit: id });
}

export function managementReviewHref(id: string, tab?: ReviewRecordTab): string {
  return workspaceHref("internal-audits", tab && tab !== "inputs" ? { review: id, tab } : { review: id });
}

export function nonconformityHref(id: string, tab?: NonconformityRecordTab): string {
  return workspaceHref(
    "internal-audits",
    tab && tab !== "details" ? { nonconformity: id, tab } : { nonconformity: id },
  );
}
