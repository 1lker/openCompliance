import type { OcIconName } from "../ui/icons";
import type { TimelineTone } from "../ui/layout";
import { formatCount, translate } from "../i18n/incidents-actions-registers";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import { postRecordBatch } from "../controls/ownerBatchTransport";
import { requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { isRecord, isTimestamp } from "../shared/decoders";
import { hasSavedChanges, saveOverRead } from "../shared/savedChanges";

export type Asset = components["schemas"]["Asset"];
export type AssetKind = components["schemas"]["AssetKind"];
export type AssetState = components["schemas"]["AssetState"];
export type AssetCounts = components["schemas"]["AssetCounts"];
export type AssetEvent = components["schemas"]["AssetEvent"];
export type AssetList = components["schemas"]["AssetList"];
export type AssetDetail = components["schemas"]["AssetDetail"];
export type AssetFacets = components["schemas"]["AssetFacets"];
export type AssetType = components["schemas"]["AssetResourceType"];
export type AssetAttention = "unowned" | "unscoped" | "review_due";
type RecordBody = components["schemas"]["AssetRecordRequest"];
type UpdateBody = components["schemas"]["AssetUpdateRequest"];

/** The source filter's value for systems recorded by hand; every other value is a connector. */
export const MANUAL_SOURCE = "manual";
/** What a cloud system is, in the order the filter offers it. */
export const ASSET_TYPES = ["server", "database", "storage", "kubernetes_cluster", "function", "web_app", "key_vault", "domain", "namespace"] as const satisfies readonly AssetType[];
export const ASSET_KINDS = ["repository", "account", "device", "system"] as const satisfies readonly AssetKind[];
export const ASSET_STATES = ["active", "not_seen", "removed", "retired"] as const satisfies readonly AssetState[];
export const ASSET_ATTENTIONS = ["unowned", "unscoped", "review_due"] as const satisfies readonly AssetAttention[];
/** The server's page size: a list page holds at most this many assets. */
export const ASSET_PAGE_SIZE = 200;
/** The most classification tags one asset carries, and the longest tag, as the server takes them. */
export const MAX_TAGS = 8;
export const MAX_TAG_LENGTH = 40;

export const kindLabels: Record<AssetKind, string> = {
  get repository() { return translate("repository"); },
  get account() { return translate("account"); },
  get device() { return translate("device"); },
  get system() { return translate("system"); },
};

export const kindPluralLabels: Record<AssetKind, string> = {
  get repository() { return translate("repositories"); },
  get account() { return translate("accounts"); },
  get device() { return translate("devices"); },
  get system() { return translate("systems"); },
};

export const typeLabels: Record<AssetType, string> = {
  get server() { return translate("assetType.server"); },
  get database() { return translate("assetType.database"); },
  get storage() { return translate("assetType.storage"); },
  get kubernetes_cluster() { return translate("assetType.kubernetes_cluster"); },
  get function() { return translate("assetType.function"); },
  get web_app() { return translate("assetType.web_app"); },
  get key_vault() { return translate("assetType.key_vault"); },
  get domain() { return translate("assetType.domain"); },
  get namespace() { return translate("assetType.namespace"); },
};

export const stateLabels: Record<AssetState, string> = {
  get active() { return translate("active"); },
  get not_seen() { return translate("notSeen"); },
  get removed() { return translate("removed"); },
  get retired() { return translate("retiredStatus"); },
};

export const attentionLabels: Record<AssetAttention, string> = {
  get unowned() { return translate("noOwner"); },
  get unscoped() { return translate("notInScopeOrNotDecided"); },
  get review_due() { return translate("reviewDue"); },
};

const eventLabels: Record<string, string> = {
  get appeared() { return translate("firstListed"); },
  get renamed() { return translate("renamed"); },
  get changed() { return translate("detailsChanged"); },
  get not_seen() { return translate("missingFromTheLastListing"); },
  get removed() { return translate("missingFor30Days"); },
  get returned() { return translate("listedAgain"); },
  get recorded() { return translate("recorded"); },
  get owner_assigned() { return translate("ownerChanged"); },
  get scope_assigned() { return translate("scopeChanged"); },
  get classified() { return translate("classificationChanged"); },
  get described() { return translate("descriptionChanged"); },
  get review_scheduled() { return translate("reviewDateChanged"); },
  get retired() { return translate("retiredStatus"); },
  get left_out_of_tests() { return translate("assetTests.leftOut"); },
  get tested_again() { return translate("assetTests.back"); },
  get risk_linked() { return translate("riskLinked"); },
  get risk_unlinked() { return translate("riskUnlinked"); },
};

/** The sign of a history entry: what a listing said, or what a person changed. Anything else is a plain change. */
const eventSigns: Record<string, { icon: OcIconName; tone?: TimelineTone }> = {
  appeared: { icon: "oc:add" },
  recorded: { icon: "oc:add" },
  not_seen: { icon: "oc:evidenceGap", tone: "warning" },
  removed: { icon: "oc:evidenceGap", tone: "warning" },
  returned: { icon: "oc:withdrawn" },
  owner_assigned: { icon: "oc:factOwner" },
  scope_assigned: { icon: "oc:programScope" },
  review_scheduled: { icon: "oc:factDate" },
  retired: { icon: "oc:retired" },
  left_out_of_tests: { icon: "oc:notApplicable" },
  tested_again: { icon: "oc:tests" },
};

export function eventSign(event: string): { icon: OcIconName; tone?: TimelineTone } {
  return eventSigns[event] ?? { icon: "oc:draft" };
}

/**
 * A cloud system is also marked as not seen when its account is no longer read, so its entry says only that. Any other
 * asset is marked so by a listing that left it out.
 */
export function eventLabel(event: string, asset: Pick<Asset, "kind" | "provider">): string {
  if (event === "not_seen" && isCloudSystem(asset)) return translate("assetOpening.stepNotSeen");
  return eventLabels[event] ?? translate("changed");
}

/** The connector that lists an asset, by its display name, or null for a system recorded by hand. */
export function sourceLabel(asset: Pick<Asset, "provider">): string | null {
  return asset.provider ? providerLabel(asset.provider) : null;
}

/** What an asset is and where it comes from, in two words: `GitHub repository`, or `System` for one recorded by hand. */
export function assetKindText(asset: Pick<Asset, "kind" | "provider">): string {
  const source = sourceLabel(asset);
  return source ? translate(`source_${asset.kind}`, { source }) : kindLabels[asset.kind];
}

/**
 * What tells two assets of one name apart: the kind, and for a cloud system also its region and account. The
 * inventory holds those in `details`; a link to an asset says them itself.
 */
export function assetLine(asset: Pick<Asset, "kind" | "provider"> & { region?: unknown; account?: unknown; accountName?: unknown }): string {
  const { region, account, accountName } = isCloudSystem(asset) ? asset : {};
  return [assetKindText(asset), region, accountName ?? account]
    .filter((part) => typeof part === "string" && part.trim() !== "").join(" · ");
}

/** A connector's display name. */
export function providerLabel(provider: string): string {
  return providerDisplay[provider as ConnectorProvider]?.label ?? provider;
}

/**
 * Where an asset sits in the program's scope, in words: its scope entry, or for a GitHub repository the decision on
 * the GitHub repositories screen, which decides a repository's scope.
 */
export function scopeText(asset: Asset): string {
  if (asset.scopeEntry) return asset.scopeEntry.name;
  if (scopedOnGitHub(asset)) {
    if (!asset.connectorScope) return translate("notDecided");
    return asset.connectorScope.decision === "out_of_scope" ? translate("outOfScope") : translate("noScopeEntry");
  }
  return translate("notInScope");
}

/** A GitHub repository, whose scope is its decision on the GitHub repositories screen, not one made here. */
export function scopedOnGitHub(asset: Pick<Asset, "kind" | "provider">): boolean {
  return asset.kind === "repository" && asset.provider === "github";
}

/** A system a cloud connector lists, with the product, account and region it reports in `details`. */
export function isCloudSystem(asset: Pick<Asset, "kind" | "provider">): boolean {
  return asset.kind === "system" && Boolean(asset.provider);
}

export function isManual(asset: Pick<Asset, "provider">): boolean {
  return !asset.provider;
}

export type AssetListQuery = {
  q: string;
  /** A connector, or `MANUAL_SOURCE`. */
  source: string | null;
  kind: AssetKind | null;
  type: AssetType | null;
  /** The cloud account, subscription or project, by its ID. */
  account: string | null;
  region: string | null;
  state: AssetState | null;
  attention: AssetAttention | null;
  page: number;
};

export function assetListParams(query: AssetListQuery): URLSearchParams {
  const params = new URLSearchParams();
  if (query.source) params.set("source", query.source);
  if (query.kind) params.set("kind", query.kind);
  if (query.type) params.set("type", query.type);
  if (query.account) params.set("account", query.account);
  if (query.region) params.set("region", query.region);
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

function isFacets(value: unknown): value is AssetFacets {
  return isRecord(value) && [value.sources, value.accounts, value.regions, value.types].every(Array.isArray);
}

function isEvent(value: unknown): value is AssetEvent {
  return isRecord(value) && typeof value.id === "string" && typeof value.event === "string" && isTimestamp(value.at);
}

/** The decision about the tests; an asset of a kind that is always tested has none. */
function isTests(value: unknown): value is AssetDetail["tests"] {
  return value == null || (isRecord(value) && (value.leftOut === null || (isRecord(value.leftOut)
    && typeof value.leftOut.reason === "string" && isTimestamp(value.leftOut.decidedAt) && isRecord(value.leftOut.decidedBy))));
}

function decodeDetail(payload: Record<string, unknown>): AssetDetail {
  if (!isAsset(payload.asset) || !Array.isArray(payload.history) || !payload.history.every(isEvent)
    || !isTests(payload.tests)) {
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
    || typeof payload.matching !== "number" || !isFacets(payload.facets)) {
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

export type AssetSkipReason = components["schemas"]["AssetBatchSkipReason"];
const OWNER_SKIP_REASONS = ["unchanged", "retired"] as const satisfies readonly AssetSkipReason[];
const SCOPE_SKIP_REASONS = ["unchanged", "retired", "decided_on_github"] as const satisfies readonly AssetSkipReason[];

/** Gives up to one page of assets one owner; retired assets and ones already theirs are skipped. */
export function reassignAssetOwners(
  access: WorkspaceAccess,
  ids: readonly string[],
  ownerMemberId: string,
  requestId: string,
  signal: AbortSignal,
) {
  return postRecordBatch({
    path: "/api/assets/reassign-owner", idsField: "assetIds", reasons: OWNER_SKIP_REASONS,
    access, ids, change: { ownerMemberId }, requestId, signal,
  });
}

/** Puts up to one page of assets in one scope entry; the GitHub screen decides a repository's scope, so those are skipped. */
export function assignAssetScope(
  access: WorkspaceAccess,
  ids: readonly string[],
  scopeEntryId: string,
  requestId: string,
  signal: AbortSignal,
) {
  return postRecordBatch({
    path: "/api/assets/assign-scope", idsField: "assetIds", reasons: SCOPE_SKIP_REASONS,
    access, ids, change: { scopeEntryId }, requestId, signal,
  });
}

type Decisions = Omit<UpdateBody, "expectedChangedAt">;

/** The decisions an update sends, as they stand on the asset now. */
function currentDecisions(asset: Asset): Decisions {
  return {
    ownerMemberId: asset.owner?.id ?? null,
    scopeEntryId: asset.scopeEntry?.id ?? null,
    classification: asset.classification,
    ...(isManual(asset) ? { description: asset.description ?? null, reviewDueOn: asset.reviewDueOn ?? null } : {}),
  };
}

/** Sends every decision on `read` with `change` applied; the server records each field that changed. */
async function updateAsset(
  access: WorkspaceAccess,
  read: Asset,
  change: Partial<Decisions>,
  signal: AbortSignal,
): Promise<AssetDetail> {
  const body: UpdateBody = { ...currentDecisions(read), ...change, expectedChangedAt: read.changedAt };
  const { payload } = await requestControlResponse(`/api/assets/${encodeURIComponent(read.id)}`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  return decodeDetail(payload);
}

/**
 * Saves `change` on the asset as it was `opened`. A colleague's change to another decision is kept; one to the same
 * decision stops the save with `RecordChangedError`.
 */
export function saveAssetChange(
  access: WorkspaceAccess,
  opened: Asset,
  change: Partial<Decisions>,
  signal: AbortSignal,
): Promise<AssetDetail> {
  return saveOverRead({
    opened,
    save: (read) => updateAsset(access, read, change, signal),
    reload: async () => (await readAsset(access, opened.id, signal)).asset,
    changesForm: (saved) => hasSavedChanges(
      currentDecisions(opened), currentDecisions(saved), Object.keys(change) as (keyof Decisions)[],
    ),
  });
}

export async function retireAsset(access: WorkspaceAccess, asset: Asset, signal: AbortSignal): Promise<AssetDetail> {
  const { payload } = await requestControlResponse(`/api/assets/${encodeURIComponent(asset.id)}/retire`, access, {
    method: "POST",
    signal,
  });
  return decodeDetail(payload);
}

/** Leaves the asset out of the tests from their next run, with a reason, or with `null` has it tested again. */
export async function decideAssetTests(
  access: WorkspaceAccess,
  asset: Asset,
  reason: string | null,
  signal: AbortSignal,
): Promise<AssetDetail> {
  const body: components["schemas"]["DecideAssetTests"] = { tested: reason === null, reason };
  const { payload } = await requestControlResponse(`/api/assets/${encodeURIComponent(asset.id)}/tests`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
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
  if (tags.length > MAX_TAGS) return translate("useUpToTags", { limit: formatCount(MAX_TAGS) });
  if (tags.some((tag) => [...tag].length > MAX_TAG_LENGTH)) return translate("keepEachTagToCharacters", { limit: formatCount(MAX_TAG_LENGTH) });
  return null;
}
