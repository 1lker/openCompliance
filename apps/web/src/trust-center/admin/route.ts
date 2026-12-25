import { workspaceHref } from "../../routes/paths";
import type { TrustCenterDocumentFilter } from "../types";

export const sections = [
  { id: "overview", label: "tabs.overview" },
  { id: "documents", label: "tabs.documents" },
  { id: "policies", label: "tabs.policies" },
  { id: "subprocessors", label: "vendors.title" },
  { id: "access", label: "requests.title" },
  { id: "branding", label: "tabs.branding" },
  { id: "updates", label: "tabs.updates" },
] as const;

export interface TrustCenterRouteState {
  q: string;
  section: typeof sections[number]["id"];
  documentId: string | null;
  status: TrustCenterDocumentFilter;
}

function isDocumentFilter(value: string | null): value is TrustCenterDocumentFilter {
  return value === "all" || value === "published" || value === "withdrawn";
}

/** Parses `/trust-center` search parameters (`document` for the open peek, `status` for list filtering). */
export function parseTrustCenterSearch(search: string): TrustCenterRouteState {
  const params = new URLSearchParams(search);
  const rawDocument = params.get("document")?.trim() ?? "";
  const rawStatus = params.get("status");
  const section = sections.find(({ id }) => id === params.get("section"))?.id;
  return {
    q: params.get("q") ?? "",
    section: rawDocument || isDocumentFilter(rawStatus) ? "documents" : section ?? "overview",
    documentId: rawDocument.length > 0 ? rawDocument : null,
    status: isDocumentFilter(rawStatus) ? rawStatus : "all",
  };
}

/** Builds the `?view=trust-center...` search string expected by `onNavigateSearch`. */
export function trustCenterSearch(next: Partial<TrustCenterRouteState>): string {
  const params = new URLSearchParams({ view: "trust-center", section: next.section ?? "documents" });
  if (next.status && next.status !== "all") params.set("status", next.status);
  if (next.q) params.set("q", next.q);
  if (next.documentId) params.set("document", next.documentId);
  return `?${params}`;
}

/** Builds a linkable `/trust-center` path URL for `<a href>` / Astryx `Link`. */
export function trustCenterHref(next: Partial<TrustCenterRouteState>): string {
  const params: Record<string, string> = {};
  if (next.section !== "overview") params.section = next.section ?? "documents";
  if (next.status && next.status !== "all") params.status = next.status;
  if (next.q) params.q = next.q;
  if (next.documentId) params.document = next.documentId;
  return workspaceHref("trust-center", params);
}
