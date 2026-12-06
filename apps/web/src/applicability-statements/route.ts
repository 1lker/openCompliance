import { isProgramRecordId } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";

const PEEK_PREFIX = "statement:";

export type StatementRoute =
  | { kind: "list"; peekId: string | null }
  | { kind: "record"; statementId: string | null };

function parsePeekId(value: string): string | null {
  if (!value.startsWith(PEEK_PREFIX)) return null;
  const id = value.slice(PEEK_PREFIX.length);
  return isProgramRecordId(id) ? id : null;
}

/** True when the URL targets a dedicated statement record page rather than the statements register. */
export function isStatementRecordRoute(search: string): boolean {
  return new URLSearchParams(search).has("statement");
}

/**
 * Parses `/applicability-statements` URL state (DESIGN.md 1.4):
 * - `?statement=<id>`: dedicated statement record page (an invalid or repeated value resolves to not-found).
 * - `?peek=statement:<id>`: register with that statement open beside the list.
 * - bare path: register list.
 */
export function parseStatementRoute(search: string): StatementRoute {
  const params = new URLSearchParams(search);
  if (params.has("statement")) {
    const ids = params.getAll("statement");
    const valid = ids.length === 1 && isProgramRecordId(ids[0]) ? ids[0]! : null;
    return { kind: "record", statementId: valid };
  }
  const peeks = params.getAll("peek");
  const peekId = peeks.length === 1 ? parsePeekId(peeks[0]!) : null;
  return { kind: "list", peekId };
}

export function statementListHref(): string {
  return workspaceHref("applicability-statements");
}

export function statementPeekHref(id: string): string {
  return workspaceHref("applicability-statements", { peek: `${PEEK_PREFIX}${id}` });
}

export function statementPageHref(id: string): string {
  return workspaceHref("applicability-statements", { statement: id });
}

export function statementListSearch(): string {
  return "?view=applicability-statements";
}

export function statementPeekSearch(id: string): string {
  return `?${new URLSearchParams({ view: "applicability-statements", peek: `${PEEK_PREFIX}${id}` })}`;
}

export function statementPageSearch(id: string): string {
  return `?${new URLSearchParams({ view: "applicability-statements", statement: id })}`;
}
