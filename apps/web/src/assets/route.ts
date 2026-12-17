import { assetRecordHref, viewPaths, workspaceHref } from "../routes/paths";
import {
  ASSET_ATTENTIONS,
  ASSET_KINDS,
  ASSET_STATES,
  ASSET_SOURCES,
  type AssetAttention,
  type AssetKind,
  type AssetListQuery,
  type AssetState,
} from "./transport";

export type AssetsRoute = AssetListQuery & {
  /** The Add system drawer is open. */
  openRecord: boolean;
};

export type AssetTab = "history" | "details";
export type AssetRecordRoute = { tab: AssetTab; from: string | null };

function oneOf<const T extends readonly string[]>(raw: string | null, allowed: T): T[number] | null {
  return raw !== null && (allowed as readonly string[]).includes(raw) ? (raw as T[number]) : null;
}

function parsePage(raw: string | null): number {
  return raw && /^[1-9][0-9]{0,5}$/.test(raw) ? Number(raw) : 1;
}

/** The register's search, filters, page and open drawer, from the address. */
export function parseAssetsRoute(search: string): AssetsRoute {
  const params = new URLSearchParams(search);
  return {
    q: params.get("q") ?? "",
    source: oneOf(params.get("source"), ASSET_SOURCES),
    kind: oneOf(params.get("kind"), ASSET_KINDS) as AssetKind | null,
    state: oneOf(params.get("state"), ASSET_STATES) as AssetState | null,
    attention: oneOf(params.get("attention"), ASSET_ATTENTIONS) as AssetAttention | null,
    page: parsePage(params.get("page")),
    openRecord: params.get("new") === "system",
  };
}

function routeParams(route: AssetsRoute): URLSearchParams {
  const params = new URLSearchParams();
  const q = route.q.trim();
  if (q) params.set("q", q);
  if (route.source) params.set("source", route.source);
  if (route.kind) params.set("kind", route.kind);
  if (route.state) params.set("state", route.state);
  if (route.attention) params.set("attention", route.attention);
  if (route.page > 1) params.set("page", String(route.page));
  if (route.openRecord) params.set("new", "system");
  return params;
}

/** A `?view=assets&…` search for `onNavigateSearch`. */
export function buildAssetsSearch(route: AssetsRoute): string {
  const params = routeParams(route);
  params.set("view", "assets");
  return `?${params.toString()}`;
}

export function assetsHref(route: AssetsRoute): string {
  return workspaceHref("assets", routeParams(route));
}

export function hasAssetFilters(route: AssetsRoute): boolean {
  return route.q.trim().length > 0 || route.source !== null || route.kind !== null || route.state !== null || route.attention !== null;
}

/** An asset's record page, remembering the register's filters for the way back. */
export function assetHref(id: string, from: AssetsRoute | null, tab: AssetTab = "history"): string {
  const params = new URLSearchParams();
  if (tab !== "history") params.set("tab", tab);
  if (from) {
    const back = routeParams({ ...from, openRecord: false }).toString();
    if (back) params.set("from", back);
  }
  return assetRecordHref(id, params);
}

export function parseAssetRecordRoute(search: string): AssetRecordRoute {
  const params = new URLSearchParams(search);
  return {
    tab: params.get("tab") === "details" ? "details" : "history",
    from: params.get("from")?.trim() || null,
  };
}

/** A `?view=assets&asset=…` search for a tab change on the record page. */
export function buildAssetRecordSearch(id: string, route: AssetRecordRoute): string {
  const params = new URLSearchParams({ view: "assets", asset: id });
  if (route.tab !== "history") params.set("tab", route.tab);
  if (route.from) params.set("from", route.from);
  return `?${params.toString()}`;
}

/** The register the record page was opened from, with its filters. */
export function assetsBackHref(from: string | null): string {
  if (!from) return viewPaths.assets;
  return assetsHref({ ...parseAssetsRoute(`?${from}`), openRecord: false });
}
