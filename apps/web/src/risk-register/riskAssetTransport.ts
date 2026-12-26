import type { WorkspaceAccess } from "../api";
import { ASSET_KINDS, ASSET_STATES } from "../assets/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";

export type RiskAsset = components["schemas"]["RiskAsset"];
export type AssetRisk = components["schemas"]["AssetRisk"];

function decodeRiskAsset(value: unknown): RiskAsset {
  if (!isRecord(value) || !isProgramRecordId(value.id) || !isProgramRecordId(value.assetId) || !isNonBlankString(value.name)
    || !isOneOf(ASSET_KINDS, value.kind) || !isOneOf(ASSET_STATES, value.state) || !isTimestamp(value.linkedAt)
    || !isLinker(value.linkedBy)) {
    throw new ControlScopeError();
  }
  return value as unknown as RiskAsset;
}

function decodeAssetRisk(value: unknown): AssetRisk {
  if (!isRecord(value) || !isProgramRecordId(value.id) || !isProgramRecordId(value.riskId) || !isNonBlankString(value.title)
    || typeof value.closed !== "boolean" || !isTimestamp(value.linkedAt) || !isLinker(value.linkedBy)) {
    throw new ControlScopeError();
  }
  return value as unknown as AssetRisk;
}

function isLinker(value: unknown): boolean {
  return isRecord(value) && typeof value.id === "string" && personOf(value, value.id) !== undefined;
}

function riskAssetsPath(riskId: string) {
  return `/api/program/risks/${encodeURIComponent(riskId)}/assets`;
}

function assetRisksPath(assetId: string) {
  return `/api/assets/${encodeURIComponent(assetId)}/risks`;
}

export function listRiskAssets(access: WorkspaceAccess, riskId: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(riskAssetsPath(riskId), "links", decodeRiskAsset, access, before, signal);
}

export function listAssetRisks(access: WorkspaceAccess, assetId: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(assetRisksPath(assetId), "links", decodeAssetRisk, access, before, signal);
}

/** Gives how many links are new; the others stood already. */
async function post(path: string, access: WorkspaceAccess, body: object, signal: AbortSignal): Promise<number> {
  const { payload } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (!isRecord(payload) || !isNonNegativeSafeInteger(payload.changed)) throw new ControlScopeError();
  return payload.changed;
}

/** Links assets to a risk. One that is already linked stays as it is, so a retry is safe. */
export function linkRiskAssets(access: WorkspaceAccess, riskId: string, assetIds: string[], signal: AbortSignal) {
  return post(riskAssetsPath(riskId), access, { assetIds } satisfies components["schemas"]["LinkRiskAssets"], signal);
}

/** Links risks to an asset, as `linkRiskAssets` does from the other side. */
export function linkAssetRisks(access: WorkspaceAccess, assetId: string, riskIds: string[], signal: AbortSignal) {
  return post(assetRisksPath(assetId), access, { riskIds } satisfies components["schemas"]["LinkAssetRisks"], signal);
}

export async function unlinkRiskAsset(access: WorkspaceAccess, riskId: string, assetId: string, signal: AbortSignal) {
  await requestControlResponse(`${riskAssetsPath(riskId)}/${encodeURIComponent(assetId)}`, access, { method: "DELETE", signal });
}
