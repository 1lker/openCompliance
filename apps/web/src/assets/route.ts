import { assetRecordHref, viewPaths, workspaceHref } from "../routes/paths";
import { providerDisplay } from "../connectors/providerDisplay";
import { isOneOf } from "../shared/decoders";
import {
  ASSET_ATTENTIONS,
  ASSET_KINDS,
  ASSET_STATES,
  ASSET_TYPES,
  MANUAL_SOURCE,
  type AssetAttention,
  type AssetKind,
  type AssetListQuery,
  type AssetState,
} from "./transport";

/** The longest filter value the server takes, in characters (`asset_routes.rs` `FILTER_MAX`). */
const FILTER_VALUE_MAX = 200;

export type AssetsRoute = AssetListQuery & {
  /** The Add system drawer is open. */
  openRecord: boolean;
};

export const ASSET_TABS = ["history", "risks", "details"] as const;
export type AssetTab = (typeof ASSET_TABS)[number];
export type AssetRecordRoute = { tab: AssetTab; from: string | null };

function oneOf<const T extends readonly string[]>(raw: string | null, allowed: T): T[number] | null {
  return raw !== null && (allowed as readonly string[]).includes(raw) ? (raw as T[number]) : null;
}

/** Any text of a sensible length: a connector, an account or a region the server knows. */
function parseText(raw: string | null): string | null {
  const value = raw?.trim() ?? "";
  return value && value.length <= FILTER_VALUE_MAX ? value : null;
}

/** The connector filter; an address saved when it had an "other connectors" value shows every source. */
function parseSource(raw: string | null): string | null {
  return raw === MANUAL_SOURCE || (raw !== null && Object.hasOwn(providerDisplay, raw)) ? raw : null;
}

function parsePage(raw: string | null): number {
  return raw && /^[1-9][0-9]{0,5}$/.test(raw) ? Number(raw) : 1;
}

/** The register's search, filters, page and open drawer, from the address. */
export function parseAssetsRoute(search: string): AssetsRoute {
  const params = new URLSearchParams(search);
  return {
    q: params.get("q") ?? "",
    source: parseSource(params.get("source")),
    kind: oneOf(params.get("kind"), ASSET_KINDS) as AssetKind | null,
    type: oneOf(params.get("type"), ASSET_TYPES),
    account: parseText(params.get("account")),
    region: parseText(params.get("region")),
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
  if (route.type) params.set("type", route.type);
  if (route.account) params.set("account", route.account);
  if (route.region) params.set("region", route.region);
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

/** How many of the filters behind the Filters button are on. */
export function assetFilterCount(route: AssetsRoute): number {
  return [route.source, route.kind, route.type, route.account, route.region, route.state, route.attention].filter(Boolean).length;
}

export function hasAssetFilters(route: AssetsRoute): boolean {
  return route.q.trim().length > 0 || assetFilterCount(route) > 0;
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
  const tab = params.get("tab");
  return {
    tab: isOneOf(ASSET_TABS, tab) ? tab : "history",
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
