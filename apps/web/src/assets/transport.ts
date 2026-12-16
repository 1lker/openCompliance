import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import { requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { isRecord, isTimestamp } from "../shared/decoders";

export type Asset = components["schemas"]["Asset"];
export type AssetKind = components["schemas"]["AssetKind"];
export type AssetState = components["schemas"]["AssetState"];
export type AssetCounts = components["schemas"]["AssetCounts"];
export type AssetEvent = components["schemas"]["AssetEvent"];
export type AssetSync = components["schemas"]["AssetSync"];
export type AssetList = components["schemas"]["AssetList"];
export type AssetDetail = components["schemas"]["AssetDetail"];
export type AssetAttention = "unowned" | "unscoped" | "review_due";
type RecordBody = components["schemas"]["AssetRecordRequest"];
type UpdateBody = components["schemas"]["AssetUpdateRequest"];

export const ASSET_KINDS = ["repository", "account", "device", "system"] as const satisfies readonly AssetKind[];
export const ASSET_STATES = ["active", "not_seen", "removed", "retired"] as const satisfies readonly AssetState[];
export const ASSET_ATTENTIONS = ["unowned", "unscoped", "review_due"] as const satisfies readonly AssetAttention[];
/** The server's page size: a list page holds at most this many assets. */
export const ASSET_PAGE_SIZE = 200;
/** The most classification tags one asset carries, and the longest tag, as the server takes them. */
export const MAX_TAGS = 8;
export const MAX_TAG_LENGTH = 40;

export const kindLabels: Record<AssetKind, string> = {
  repository: "Repository",
  account: "Account",
  device: "Device",
  system: "System",
};

export const kindPluralLabels: Record<AssetKind, string> = {
  repository: "Repositories",
  account: "Accounts",
  device: "Devices",
  system: "Systems",
};

export const stateLabels: Record<AssetState, string> = {
  active: "Active",
  not_seen: "Not seen",
  removed: "Removed",
  retired: "Retired",
};

export const attentionLabels: Record<AssetAttention, string> = {
  unowned: "No owner",
  unscoped: "Not in scope or not decided",
  review_due: "Review due",
};

const eventLabels: Record<string, string> = {
  appeared: "First listed",
  renamed: "Renamed",
  changed: "Details changed",
  not_seen: "Missing from the last listing",
  removed: "Missing for 30 days",
  returned: "Listed again",
  recorded: "Recorded",
  owner_assigned: "Owner changed",
  scope_assigned: "Scope changed",
  classified: "Classification changed",
  described: "Description changed",
  review_scheduled: "Review date changed",
  retired: "Retired",
};

export function eventLabel(event: string): string {
  return eventLabels[event] ?? "Changed";
}

/** The connector that lists an asset, by its display name, or null for a system recorded by hand. */
export function sourceLabel(asset: Pick<Asset, "provider">): string | null {
  if (!asset.provider) return null;
  return providerDisplay[asset.provider as ConnectorProvider]?.label ?? asset.provider;
}

/**
 * Where an asset sits in the program's scope, in words: its scope entry, or for a GitHub repository the decision on
 * the GitHub repositories screen, which decides a repository's scope.
 */
export function scopeText(asset: Asset): string {
  if (asset.scopeEntry) return asset.scopeEntry.name;
  if (scopedOnGitHub(asset)) {
    if (!asset.connectorScope) return "Not decided";
    return asset.connectorScope.decision === "out_of_scope" ? "Out of scope" : "No scope entry";
  }
  return "Not in scope";
}

/** A GitHub repository, whose scope is its decision on the GitHub repositories screen, not one made here. */
export function scopedOnGitHub(asset: Pick<Asset, "kind" | "provider">): boolean {
  return asset.kind === "repository" && asset.provider === "github";
}

export function isManual(asset: Pick<Asset, "provider">): boolean {
  return !asset.provider;
}

export type AssetListQuery = {
  q: string;
  kind: AssetKind | null;
  state: AssetState | null;
  attention: AssetAttention | null;
  page: number;
};

export function assetListParams(query: AssetListQuery): URLSearchParams {
  const params = new URLSearchParams();
  if (query.kind) params.set("kind", query.kind);
  if (query.state) params.set("state", query.state);
  if (query.attention) params.set("attention", query.attention);
  const q = query.q.trim();
  if (q) params.set("q", q);
  if (query.page > 1) params.set("offset", String((query.page - 1) * ASSET_PAGE_SIZE));
  return params;
}

function isAsset(value: unknown): value is Asset {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.name === "string"
    && (ASSET_KINDS as readonly unknown[]).includes(value.kind)
    && (ASSET_STATES as readonly unknown[]).includes(value.state)
    && Array.isArray(value.classification)
    && value.classification.every((tag) => typeof tag === "string")
    && isTimestamp(value.firstSeenAt)
    && isTimestamp(value.lastSeenAt);
}

function isEvent(value: unknown): value is AssetEvent {
  return isRecord(value) && typeof value.id === "string" && typeof value.event === "string" && isTimestamp(value.at);
}

function decodeDetail(payload: Record<string, unknown>): AssetDetail {
  if (!isAsset(payload.asset) || !Array.isArray(payload.history) || !payload.history.every(isEvent)) {
    throw new Error("Invalid asset");
  }
  return payload as unknown as AssetDetail;
}

/** One page of the inventory with how many assets need each decision. */
export async function listAssets(access: WorkspaceAccess, query: AssetListQuery, signal: AbortSignal): Promise<AssetList> {
  const params = assetListParams(query);
  const suffix = params.toString();
  const { payload } = await requestControlResponse(`/api/assets${suffix ? `?${suffix}` : ""}`, access, { signal });
  if (!Array.isArray(payload.assets) || !payload.assets.every(isAsset) || !isRecord(payload.counts)
    || typeof payload.matching !== "number") {
    throw new Error("Invalid asset list");
  }
  return payload as unknown as AssetList;
}

export async function readAsset(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<AssetDetail> {
  const { payload } = await requestControlResponse(`/api/assets/${encodeURIComponent(id)}`, access, { signal });
  return decodeDetail(payload);
}

export type ManualSystem = Omit<RecordBody, "requestId">;

/** Records a system with no connector; a retry with the same request ID records it once. */
export async function recordSystem(
  access: WorkspaceAccess,
  system: ManualSystem,
  requestId: string,
  signal: AbortSignal,
): Promise<AssetDetail> {
  const body: RecordBody = { ...system, requestId };
  const { payload } = await requestControlResponse("/api/assets", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  return decodeDetail(payload);
}

/** The decisions an update sends, as they stand on the asset now. */
export function currentDecisions(asset: Asset): UpdateBody {
  return {
    ownerMemberId: asset.owner?.id ?? null,
    scopeEntryId: asset.scopeEntry?.id ?? null,
    classification: asset.classification,
    ...(isManual(asset) ? { description: asset.description ?? null, reviewDueOn: asset.reviewDueOn ?? null } : {}),
  };
}

/** Sends every decision on the asset with `change` applied; the server records each field that changed. */
export async function updateAsset(
  access: WorkspaceAccess,
  asset: Asset,
  change: Partial<UpdateBody>,
  signal: AbortSignal,
): Promise<AssetDetail> {
  const body: UpdateBody = { ...currentDecisions(asset), ...change };
  const { payload } = await requestControlResponse(`/api/assets/${encodeURIComponent(asset.id)}`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  return decodeDetail(payload);
}

export async function retireAsset(access: WorkspaceAccess, asset: Asset, signal: AbortSignal): Promise<AssetDetail> {
  const { payload } = await requestControlResponse(`/api/assets/${encodeURIComponent(asset.id)}/retire`, access, {
    method: "POST",
    signal,
  });
  return decodeDetail(payload);
}

/** Trims and lowercases tags and drops repeats, as the server stores them. */
export function normalizeTags(tags: readonly string[]): string[] {
  const seen = new Set<string>();
  for (const raw of tags) {
    const tag = raw.trim().toLowerCase();
    if (tag) seen.add(tag);
  }
  return [...seen].sort();
}

/** Why a tag list cannot be saved, or null when it can. */
export function tagProblem(tags: readonly string[]): string | null {
  if (tags.length > MAX_TAGS) return `Use up to ${MAX_TAGS} tags.`;
  if (tags.some((tag) => [...tag].length > MAX_TAG_LENGTH)) return `Keep each tag to ${MAX_TAG_LENGTH} characters.`;
  return null;
}
