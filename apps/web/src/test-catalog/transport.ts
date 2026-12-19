import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { components } from "../generated/schema";
import { translate } from "../i18n/securityOperations";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { decodeSettings, type TestSetting } from "./settings";

export type TestCatalog = components["schemas"]["TestCatalog"];
export type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];
export type TestScopeState = components["schemas"]["TestScopeState"];
export type UnknownTestRule = components["schemas"]["UnknownTestRule"];
/** A test's page as the API sends it, with its settings decoded. */
export type TestRuleDetail = Omit<components["schemas"]["TestRuleDetail"], "settings"> & { settings: TestSetting[] };
export type TestRun = components["schemas"]["TestRun"];
export type TestIntendedControl = components["schemas"]["TestIntendedControl"];
export type TestStarterControl = components["schemas"]["TestStarterControl"];
export type TestDetachedControl = components["schemas"]["TestDetachedControl"];
export type TestCadence = components["schemas"]["TestCadence"];
export type TestRuleVersion = components["schemas"]["TestRuleVersion"];
export type TestRequirement = components["schemas"]["TestRequirement"];
export type CoverageReason = components["schemas"]["ConnectorCoverageReason"];

/** Stored controls identify a test by its rule ID and a version suffix, e.g. github.change-approval@1. */
export function testForRule(entries: readonly TestCatalogEntry[], rule: string) {
  const id = rule.split("@", 1)[0];
  return entries.find((entry) => entry.ruleId === id || entry.version === rule);
}

const catalogPath = "/api/test-catalog";

async function read(path: string, access: WorkspaceAccess, signal: AbortSignal) {
  if (access.role !== "operator" && access.role !== "reviewer") throw new ControlScopeError();
  const response = await fetch(path, { signal, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload));
  }
  if (!isRecord(payload) || !isRecord(payload.access)
    || typeof payload.access.workspaceId !== "string"
    || typeof payload.access.memberId !== "string"
    || (payload.access.role !== "operator" && payload.access.role !== "reviewer" && payload.access.role !== "participant")
    || !sameMemberScope({ workspaceId: payload.access.workspaceId, memberId: payload.access.memberId, role: payload.access.role }, access)) {
    throw new ControlScopeError();
  }
  return payload;
}

// Records and both peeks read the same field. Resolve it on access so a language
// change also updates entries already loaded in the catalogue.
function localizedEntry(entry: TestCatalogEntry): TestCatalogEntry {
  const { current } = entry;
  const sentence = current.whyItMatters?.trim();
  if (!sentence) return entry;
  const key = current.version.replaceAll(".", "-");
  return {
    ...entry,
    current: {
      ...current,
      get whyItMatters() {
        return translate(`tests.rationale.${key}`, { defaultValue: sentence });
      },
    },
  };
}

export async function readCatalog(access: WorkspaceAccess, signal: AbortSignal): Promise<TestCatalog> {
  const payload = await read(catalogPath, access, signal);
  if (!Array.isArray(payload.entries) || !Array.isArray(payload.unknown)) throw new ApiError(500);
  const catalog = payload as TestCatalog;
  return { ...catalog, entries: catalog.entries.map(localizedEntry) };
}

export async function readRule(access: WorkspaceAccess, ruleId: string, after: string | null, signal: AbortSignal): Promise<TestRuleDetail> {
  const query = after ? `?${new URLSearchParams({ after })}` : "";
  const payload = await read(`${catalogPath}/${encodeURIComponent(ruleId)}${query}`, access, signal);
  if (!isRecord(payload.entry) || !Array.isArray(payload.runs) || !Array.isArray(payload.controls)
    || !Array.isArray(payload.intendedControls) || !Array.isArray(payload.starterControls)
    || !Array.isArray(payload.detachedControls)) throw new ApiError(500);
  let settings: TestSetting[];
  try {
    settings = decodeSettings(payload.settings);
  } catch {
    throw new ApiError(500);
  }
  const detail = payload as Omit<TestRuleDetail, "settings">;
  return { ...detail, entry: localizedEntry(detail.entry), settings };
}

export type TestOwner = components["schemas"]["TestOwner"];

/**
 * Makes `ownerMemberId` the test's owner, or with `null` returns the test to its main control's owner. Resolves to
 * the test's owner after the change: `null` when it has no main control and no chosen owner.
 */
export async function changeTestOwner(
  access: WorkspaceAccess,
  ruleId: string,
  ownerMemberId: string | null,
): Promise<TestOwner | null> {
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(`${catalogPath}/${encodeURIComponent(ruleId)}/owner`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ownerMemberId }),
    cache: "no-store",
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || payload.ruleId !== ruleId || !("owner" in payload)) throw new ControlScopeError();
  if (payload.owner !== null && (!isRecord(payload.owner) || !isRecord(payload.owner.person))) throw new ApiError(500);
  return payload.owner as TestOwner | null;
}
