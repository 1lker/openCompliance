import { workspaceHref } from "../routes/paths";
import { parsePageParam } from "../shared/pageParam";

export type Soc2DocumentTab = "document" | "signed" | "history";

/** `page` is the list's page, from 1; `revision` opens an earlier revision of the document. */
export type Soc2DocumentsRoute = { documentId: string | null; revision: number | null; tab: Soc2DocumentTab; page: number };

export function parseSoc2DocumentsRoute(search: string): Soc2DocumentsRoute {
  const params = new URLSearchParams(search);
  const document = params.get("document");
  const revision = params.get("revision");
  const tab = params.get("tab");
  return {
    documentId: document && /^[1-9][0-9]{0,18}$/.test(document) ? document : null,
    revision: revision && /^[1-9][0-9]{0,8}$/.test(revision) ? Number(revision) : null,
    tab: tab === "signed" || tab === "history" ? tab : "document",
    page: parsePageParam(params.get("page")),
  };
}

function params(next: Partial<Soc2DocumentsRoute>): Record<string, string> {
  const result: Record<string, string> = {};
  if (next.documentId) result.document = next.documentId;
  if (next.revision) result.revision = String(next.revision);
  if (next.tab && next.tab !== "document") result.tab = next.tab;
  if (next.page && next.page > 1) result.page = String(next.page);
  return result;
}

/** A `?view=soc2-documents` search for in-place navigation. */
export function soc2DocumentsSearch(next: Partial<Soc2DocumentsRoute>): string {
  return `?${new URLSearchParams({ view: "soc2-documents", ...params(next) })}`;
}

/** A linkable `/audits/soc2-documents` path for `<a href>`. */
export function soc2DocumentsHref(next: Partial<Soc2DocumentsRoute> = {}): string {
  return workspaceHref("soc2-documents", params(next));
}
