import { workspaceHref } from "../routes/paths";

const POSITIVE_ID = /^[1-9][0-9]*$/;

export type MigrationsRoute =
  | { kind: "list" }
  | { kind: "new" }
  | { kind: "report"; importId: string }
  | { kind: "invalid-report" };

/** Parses `/migrations` search parameters (`?new=1` or `?import=<id>`). */
export function parseMigrationsRoute(search: string): MigrationsRoute {
  const params = new URLSearchParams(search);
  const importId = params.get("import");
  if (importId !== null) {
    return POSITIVE_ID.test(importId) ? { kind: "report", importId } : { kind: "invalid-report" };
  }
  if (params.has("new")) {
    return { kind: "new" };
  }
  return { kind: "list" };
}

/** Builds the `?view=migrations...` search string expected by `onNavigateSearch`. */
export function migrationsSearch(target: { kind: "list" } | { kind: "new" } | { kind: "report"; importId: string }): string {
  const params = new URLSearchParams({ view: "migrations" });
  if (target.kind === "new") params.set("new", "1");
  if (target.kind === "report") params.set("import", target.importId);
  return `?${params}`;
}

/** Builds a linkable `/migrations` path URL for `<a href>` / Astryx `Link`. */
export function migrationHref(target: { kind: "list" } | { kind: "new" } | { kind: "report"; importId: string }): string {
  if (target.kind === "new") return workspaceHref("migrations", { new: "1" });
  if (target.kind === "report") return workspaceHref("migrations", { import: target.importId });
  return workspaceHref("migrations");
}
