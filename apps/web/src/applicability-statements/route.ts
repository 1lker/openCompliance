import { isProgramRecordId } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";

const PEEK_PREFIX = "statement:";
const CONTROL_PEEK_PREFIX = "control:";

export type StatementListPeek =
  | { kind: "statement"; id: string }
  | { kind: "control"; id: string };

export type StatementRoute =
  | { kind: "list"; peekId: string | null; controlPeekId: string | null; peek: StatementListPeek | null }
  | { kind: "record"; statementId: string | null; controlPeekId: string | null };

function parsePrefixedId(value: string, prefix: string): string | null {
  if (!value.startsWith(prefix)) return null;
  const id = value.slice(prefix.length);
  return isProgramRecordId(id) ? id : null;
}

function parseListPeek(value: string): StatementListPeek | null {
  const statementId = parsePrefixedId(value, PEEK_PREFIX);
  if (statementId) return { kind: "statement", id: statementId };
  const controlId = parsePrefixedId(value, CONTROL_PEEK_PREFIX);
  if (controlId) return { kind: "control", id: controlId };
  return null;
}

/** True when the URL targets a dedicated statement record page rather than the statements register. */
export function isStatementRecordRoute(search: string): boolean {
  return new URLSearchParams(search).has("statement");
}

/**
 * Parses applicability statements URL state (DESIGN.md 1.4):
 * - `?statement=<id>`: dedicated statement record page (optionally with `?peek=control:<id>`).
 * - `?peek=statement:<id>` or `?peek=control:<id>`: register with that statement or control open beside the list.
 * - bare path: register list.
 */
export function parseStatementRoute(search: string): StatementRoute {
  const params = new URLSearchParams(search);
  const peeks = params.getAll("peek");
  if (params.has("statement")) {
    const ids = params.getAll("statement");
    const valid = ids.length === 1 && isProgramRecordId(ids[0]) ? ids[0]! : null;
    const controlPeekId = peeks.length === 1 ? parsePrefixedId(peeks[0]!, CONTROL_PEEK_PREFIX) : null;
    return { kind: "record", statementId: valid, controlPeekId };
  }
  const peek = peeks.length === 1 ? parseListPeek(peeks[0]!) : null;
  return {
    kind: "list",
    peekId: peek?.kind === "statement" ? peek.id : null,
    controlPeekId: peek?.kind === "control" ? peek.id : null,
    peek,
  };
}

/** Adds or replaces `?peek=<value>` on a view search string, or removes it when `value` is null. */
export function withStatementPeek(search: string, value: string | null): string {
  const params = new URLSearchParams(search);
  if (value) params.set("peek", value);
  else params.delete("peek");
  const query = params.toString();
  return query ? `?${query}` : "";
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
