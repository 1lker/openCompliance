import { isOptionalSelfReported, type WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPositiveSafeInteger, isRecord, isStringArray } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { createRequestId } from "../shared/requestId";

export type PackSummary = components["schemas"]["PackSummary"];
export type GapView = components["schemas"]["GapView"];
export type Requirement = components["schemas"]["Requirement"];
export type ImportPreview = components["schemas"]["ImportPreview"];
export type PackProblem = components["schemas"]["PackProblem"];
export type RequirementControlTest = components["schemas"]["RequirementControlTest"];
export type RequirementCrosswalks = components["schemas"]["RequirementCrosswalks"];
export type EditionDifference = components["schemas"]["EditionDifference"];
export type EditionChange = components["schemas"]["EditionChange"];
type EditionPlacement = components["schemas"]["EditionPlacement"];
export type ControlSuggestion = components["schemas"]["ControlSuggestion"];
export type ReadinessFigure = components["schemas"]["ReadinessFigure"];
export type FrameworkLevel = components["schemas"]["FrameworkLevel"];
export type FrameworkLevels = components["schemas"]["FrameworkLevels"];
export type FrameworkReadiness = components["schemas"]["FrameworkReadiness"];
export type MappedControl = components["schemas"]["MappedControl"];
export type AuditPeriod = components["schemas"]["AuditPeriod"];
export type ControlPeriods = components["schemas"]["ControlPeriods"];
type ReadinessView = components["schemas"]["ReadinessView"];
/** One reading of a framework's readiness: today's, or a closed audit period's with the periods it had evidence for. */
export type ReadinessReading = Pick<ReadinessView, "readiness" | "period" | "periods" | "evidencePeriods">;
type ImportSource =
  | { format: "json"; content: string }
  | { format: "csv"; content: string; framework: string; name: string; edition: string; sourceNote: string; licenceNote: string }
  | { format: "publisher"; publisher: components["schemas"]["Publisher"]; content: string };

export type PackKey = Pick<PackSummary, "origin" | "framework" | "edition">;

const packsPath = "/api/framework-packs";

export function packKey(pack: PackKey) {
  return `${pack.origin}/${pack.framework}/${pack.edition}`;
}

export function parsePackKey(value: string | null): PackKey | undefined {
  const [origin, framework, edition, ...rest] = (value ?? "").split("/");
  if (rest.length || !framework || !edition || (origin !== "shipped" && origin !== "custom")) return undefined;
  return { origin, framework, edition };
}

function packPath(pack: PackKey, suffix: string) {
  return `${packsPath}/${pack.origin}/${encodeURIComponent(pack.framework)}/${encodeURIComponent(pack.edition)}/${suffix}`;
}

function isEvidenceCount(value: unknown) {
  return isRecord(value) && isCount(value.met) && isCount(value.total);
}

function isEvidenceProgress(value: unknown) {
  return isRecord(value) && isEvidenceCount(value.controls) && isEvidenceCount(value.policies)
    && isEvidenceCount(value.evidenceDocuments) && isEvidenceCount(value.checks);
}

function isPack(value: unknown): value is PackSummary {
  return isRecord(value) && (value.origin === "shipped" || value.origin === "custom")
    && typeof value.framework === "string" && typeof value.edition === "string" && typeof value.name === "string"
    && typeof value.requirementCount === "number" && typeof value.mappedRequirementCount === "number"
    && (value.superseded === undefined || typeof value.superseded === "boolean")
    && (value.evidenceProgress == null || isEvidenceProgress(value.evidenceProgress))
    && typeof value.active === "boolean" && (value.readiness == null || isReadinessFigure(value.readiness));
}

/** Every pack; without readiness the server leaves out the figures that take it longest. */
export async function listPacks(
  access: WorkspaceAccess,
  signal: AbortSignal,
  { withReadiness = true }: { withReadiness?: boolean } = {},
): Promise<PackSummary[]> {
  const path = withReadiness ? packsPath : `${packsPath}?readiness=false`;
  const { payload, status } = await requestControlResponse(path, access, { signal });
  const packs = payload.packs;
  if (status !== 200 || !Array.isArray(packs) || !packs.every(isPack)) throw new ControlScopeError();
  return packs;
}

export async function setActivation(access: WorkspaceAccess, pack: PackKey, active: boolean, requestId: string, signal: AbortSignal) {
  const { payload } = await requestControlResponse(packPath(pack, "activation"), access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, active }),
  });
  if (!isPack(payload.pack) || payload.pack.active !== active) throw new ControlScopeError();
  return payload.pack;
}

export async function readGaps(
  access: WorkspaceAccess,
  pack: PackKey,
  signal: AbortSignal,
  options?: { preview?: boolean },
): Promise<GapView> {
  const suffix = options?.preview ? "requirements?preview=true" : "requirements";
  const { payload, status } = await requestControlResponse(packPath(pack, suffix), access, { signal });
  if (status !== 200 || !isPack(payload.pack) || !Array.isArray(payload.requirements) || !isRecord(payload.counts)
    || !Array.isArray(payload.unmappedCitations)) throw new ControlScopeError();
  return payload as unknown as GapView;
}

const EDITION_CHANGES: readonly string[] = ["unchanged", "changed", "moved", "divided", "new", "removed"] satisfies EditionChange[];

function isEditionRequirement(value: unknown) {
  return isRecord(value) && typeof value.identifier === "string" && value.identifier !== "" && typeof value.title === "string";
}

function isEditionDifference(value: unknown): value is EditionDifference {
  return isRecord(value) && typeof value.change === "string" && EDITION_CHANGES.includes(value.change)
    && (value.earlier === null ? value.change === "new" : isEditionRequirement(value.earlier))
    && (value.later === null ? value.change === "removed" || value.change === "divided" : isEditionRequirement(value.later))
    && Array.isArray(value.controls) && value.controls.every((control) => isRecord(control)
      && typeof control.id === "string" && typeof control.title === "string");
}

/** What changes between an edition of a framework and a later one, with the controls mapped to the earlier edition. */
export async function compareEditions(access: WorkspaceAccess, pack: PackKey, laterEdition: string, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(
    packPath({ ...pack, edition: laterEdition }, `comparison?${new URLSearchParams({ from: pack.edition })}`), access, { signal });
  const { differences, statedOnTrustCenter } = payload;
  if (status !== 200 || !Array.isArray(differences) || !differences.every(isEditionDifference) || typeof statedOnTrustCenter !== "boolean") {
    throw new Error("Invalid edition comparison");
  }
  return { differences, statedOnTrustCenter };
}

/** Moves the workspace to a later edition: it becomes active with the controls mapped, and the earlier one read-only. */
export async function moveEdition(
  access: WorkspaceAccess, pack: PackKey, laterEdition: string, placements: EditionPlacement[], requestId: string, signal: AbortSignal,
) {
  const { payload, status } = await requestControlResponse(packPath({ ...pack, edition: laterEdition }, "move"), access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, from: pack.edition, placements }),
  });
  if (status !== 200 || !isPack(payload.pack)) throw new Error("Invalid edition move");
}

/** Decides, with a reason, that one requirement does not apply, or takes that back with none. */
export async function decideRequirement(access: WorkspaceAccess, pack: PackKey, identifier: string, reason: string | null) {
  const { payload } = await requestControlResponse(
    packPath(pack, `requirements/${encodeURIComponent(identifier)}/applicability`), access, {
      method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ applies: reason === null, reason }),
      signal: withRequestTimeout(undefined),
    });
  if (!isRecord(payload.applicability) || payload.applicability.notApplicable !== (reason !== null)) throw new ControlScopeError();
}

/** Counts only the requirements of one level of the framework, or every requirement with `null`. */
export async function chooseLevel(access: WorkspaceAccess, pack: PackKey, level: FrameworkLevel | null) {
  const { payload } = await requestControlResponse(packPath(pack, "level"), access, {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(level ?? { level: null }),
    signal: withRequestTimeout(undefined),
  });
  const chosen = isRecord(payload.levels) ? payload.levels.chosen : null;
  if ((isRecord(chosen) ? chosen.level : null) !== (level?.level ?? null)) throw new ControlScopeError();
}

function isTestControl(value: unknown) {
  return isRecord(value) && typeof value.controlId === "string" && typeof value.title === "string"
    && isPositiveSafeInteger(value.controlRevision);
}

function isControlTest(value: unknown): value is RequirementControlTest {
  return isRecord(value) && typeof value.ruleId === "string" && typeof value.title === "string"
    && typeof value.provider === "string" && Object.hasOwn(providerDisplay, value.provider)
    && Array.isArray(value.controls) && value.controls.length > 0 && value.controls.every(isTestControl);
}

/** The tests of the controls mapped to a requirement that do not count as its automated tests. */
export async function readControlTests(access: WorkspaceAccess, pack: PackKey, identifier: string, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(
    packPath(pack, `requirements/${encodeURIComponent(identifier)}/control-tests`), access, { signal });
  const tests = payload.tests;
  if (status !== 200 || !Array.isArray(tests) || !tests.every(isControlTest)) throw new Error("Invalid control tests");
  return tests;
}

function isLinkedRequirement(value: unknown, sources: number) {
  return isRecord(value) && typeof value.framework === "string" && typeof value.edition === "string"
    && typeof value.name === "string" && typeof value.identifier === "string" && typeof value.title === "string"
    && (value.superseded === undefined || typeof value.superseded === "boolean")
    && typeof value.active === "boolean"
    && Array.isArray(value.controls) && value.controls.every((control) => isRecord(control)
      && typeof control.controlId === "string" && typeof control.title === "string")
    && Array.isArray(value.sources) && value.sources.length > 0
    && value.sources.every((index) => Number.isSafeInteger(index) && (index as number) >= 0 && (index as number) < sources);
}

function isCrosswalkSource(value: unknown) {
  return isRecord(value) && ["publisher", "title", "sourceUrl", "licence", "note"].every((key) => typeof value[key] === "string")
    && String(value.sourceUrl).startsWith("https://");
}

/**
 * The requirements of other shipped frameworks that the publishers' crosswalks link to a requirement, with the
 * controls mapped to them. Information only: none of them counts for the requirement.
 */
export async function readCrosswalks(access: WorkspaceAccess, pack: PackKey, identifier: string, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(
    packPath(pack, `requirements/${encodeURIComponent(identifier)}/crosswalks`), access, { signal });
  const { linked, sources } = payload;
  if (status !== 200 || !Array.isArray(sources) || !sources.every(isCrosswalkSource)
    || !Array.isArray(linked) || !linked.every((item) => isLinkedRequirement(item, sources.length))) {
    throw new Error("Invalid crosswalks");
  }
  return payload as unknown as Pick<RequirementCrosswalks, "linked" | "sources">;
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

/** The readiness figure: how many requirements are met of those that apply, and the percentage, `null` when none apply. */
function isReadinessFigure(value: unknown) {
  return isRecord(value) && isCount(value.met) && isCount(value.applicable) && isCount(value.dueSoon)
    && isCount(value.notMet) && isCount(value.notApplicable) && (value.percent === null || isCount(value.percent))
    && (value.outsideLevel === undefined || isCount(value.outsideLevel))
    && (value.level === undefined || (isRecord(value.level) && typeof value.level.level === "string"));
}

/** One readiness part: how many of its items are in place of how many it counts, and the ones that are not. */
function isReadinessPart(value: unknown, isItem: (item: unknown) => boolean) {
  return isRecord(value) && isCount(value.met) && isCount(value.total) && Array.isArray(value.missing) && value.missing.every(isItem);
}

// A state or a result is any text: a value this client does not know reads as "Not available", it never fails the read.
const isText = (value: unknown): value is string => typeof value === "string";
const isTextOrNone = (value: unknown) => value == null || isText(value);
const isPerson = (value: unknown) => isRecord(value) && isText(value.id) && isText(value.displayName);
const isControlName = (value: unknown) => isRecord(value) && isText(value.controlId) && isText(value.title);

function isControlGap(value: unknown) {
  return isRecord(value) && isText(value.controlId) && isText(value.title) && isCount(value.documentsNotCollected)
    && (value.evidenceNotDefined === undefined || typeof value.evidenceNotDefined === "boolean")
    && isRecord(value.freshness) && isText(value.freshness.state) && isTextOrNone(value.freshness.date)
    && (value.owner == null || isPerson(value.owner)) && isStringArray(value.requirements);
}

/**
 * A check not passing; one a script reported names its custom rule and token, as every check read does. A passed
 * check whose custom rule is not reported says so.
 */
function isCheckGap(value: unknown) {
  return isRecord(value) && isText(value.checkId) && isText(value.title) && isText(value.checkedAt) && isText(value.result)
    && isText(value.controlId) && isText(value.controlTitle) && isStringArray(value.requirements)
    && isOptionalSelfReported(value.selfReported) && typeof value.notReported === "boolean";
}

function isPolicyGap(value: unknown) {
  return isRecord(value) && isText(value.title) && typeof value.required === "boolean" && isText(value.state)
    && (value.policy == null || (isRecord(value.policy) && isText(value.policy.policyId) && isText(value.policy.title)
      && isText(value.policy.state) && isCount(value.policy.currentRevision)))
    && Array.isArray(value.controls) && value.controls.every(isControlName) && isStringArray(value.requirements);
}

function isDocumentGap(value: unknown) {
  return isRecord(value) && isText(value.itemId) && isText(value.name) && isText(value.state) && isTextOrNone(value.evidenceOn)
    && isTextOrNone(value.dueOn) && isText(value.controlId) && isText(value.controlTitle) && isStringArray(value.requirements);
}

function isRequirementGap(value: unknown) {
  return isRecord(value) && isText(value.identifier) && isText(value.title) && isText(value.state)
    && (value.retiredControlCount === undefined || isCount(value.retiredControlCount));
}

function isAuditPeriod(value: unknown): value is AuditPeriod {
  return isRecord(value) && isText(value.engagementId) && isText(value.title) && isControlDate(value.lastDay)
    && (value.startsOn === null || isControlDate(value.startsOn));
}

const PERIOD_EVIDENCE: readonly string[] = ["covered", "gap", "open", "not_required"];

function isControlPeriods(value: unknown) {
  return isRecord(value) && isText(value.controlId) && isText(value.title) && Array.isArray(value.periods)
    && value.periods.every((period) => isRecord(period) && isControlDate(period.start) && isControlDate(period.end)
      && isText(period.state) && PERIOD_EVIDENCE.includes(period.state));
}

function isFrameworkReadiness(readiness: unknown) {
  return isRecord(readiness) && typeof readiness.asOf === "string" && isControlDate(readiness.judgedOn)
    && typeof readiness.resultsDeleted === "boolean" && typeof readiness.wasActive === "boolean" && isReadinessFigure(readiness.figure)
    && isReadinessPart(readiness.controls, isControlGap) && isReadinessPart(readiness.checks, isCheckGap)
    && isReadinessPart(readiness.policies, isPolicyGap) && isReadinessPart(readiness.evidenceDocuments, isDocumentGap)
    && Array.isArray(readiness.requirements) && readiness.requirements.every(isRequirementGap)
    && (readiness.kept === undefined || (isRecord(readiness.kept) && isText(readiness.kept.keptAt) && typeof readiness.kept.listsMatch === "boolean"));
}

/**
 * An active framework's readiness: the figure, its parts and what each part is missing. Today's without `period`;
 * with a closed audit period's engagement ID, as of that period's last day.
 */
export async function readReadiness(
  access: WorkspaceAccess, pack: PackKey, period: string | null, signal: AbortSignal,
): Promise<ReadinessReading> {
  const query = period === null ? "" : `?${new URLSearchParams({ period })}`;
  const { payload, status } = await requestControlResponse(packPath(pack, `readiness${query}`), access, { signal });
  if (status !== 200 || !isFrameworkReadiness(payload.readiness)
    || !(payload.period === null || isAuditPeriod(payload.period))
    || (isAuditPeriod(payload.period) ? payload.period.engagementId : null) !== period
    || !Array.isArray(payload.periods) || !payload.periods.every(isAuditPeriod)
    || !Array.isArray(payload.evidencePeriods) || !payload.evidencePeriods.every(isControlPeriods)) {
    throw new ControlScopeError();
  }
  return payload as unknown as ReadinessReading;
}

const SUGGESTION_BASES: readonly unknown[] = ["starter_control", "crosswalk", "shared_starter_controls"];

function isSuggestion(value: unknown): value is ControlSuggestion {
  return isRecord(value) && isText(value.requirementIdentifier) && isText(value.requirementTitle)
    && isText(value.controlId) && isText(value.controlTitle) && isRecord(value.reason)
    && SUGGESTION_BASES.includes(value.reason.basis)
    && (value.reason.identifiers === undefined || isStringArray(value.reason.identifiers));
}

/** The workspace's own controls that shipped mappings link to requirements without a control. None of them counts yet. */
export async function readSuggestions(access: WorkspaceAccess, pack: PackKey, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(packPath(pack, "control-suggestions"), access, { signal });
  const { suggestions, withoutSuggestion, compared } = payload;
  if (status !== 200 || !Array.isArray(suggestions) || !suggestions.every(isSuggestion) || !isCount(withoutSuggestion)
    || typeof compared !== "boolean") throw new Error("Invalid control suggestions");
  return { suggestions, withoutSuggestion, compared };
}

/** Accepts suggestions, which maps their controls, or dismisses them: all of them or none. */
export async function decideSuggestions(
  access: WorkspaceAccess, pack: PackKey, accept: boolean, chosen: readonly ControlSuggestion[], requestId: string, signal: AbortSignal,
) {
  const suggestions = chosen.map(({ requirementIdentifier, controlId }) => ({ requirementIdentifier, controlId }));
  const { payload } = await requestControlResponse(packPath(pack, "control-suggestions"), access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, accept, suggestions }),
  });
  if (payload.decided !== chosen.length) throw new Error("Invalid control suggestion decision");
}

export async function mapControl(
  access: WorkspaceAccess, pack: PackKey, requirementIdentifier: string, controlId: string, requestId: string, signal: AbortSignal,
) {
  const { payload, status } = await requestControlResponse(packPath(pack, "mappings"), access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal,
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, requirementIdentifier, controlId }),
  });
  if (!isRecord(payload.mapping) || payload.mapping.controlId !== controlId
    || payload.mapping.requirementIdentifier !== requirementIdentifier) throw new ControlScopeError();
  return status;
}

export async function unmapControl(
  access: WorkspaceAccess, pack: PackKey, requirementIdentifier: string, controlId: string, signal: AbortSignal,
) {
  const path = packPath(pack, `mappings/${encodeURIComponent(requirementIdentifier)}/${encodeURIComponent(controlId)}`);
  const { payload, status } = await requestControlResponse(path, access, {
    method: "DELETE", signal,
  });
  if (status !== 200 || !isRecord(payload.mapping) || payload.mapping.controlId !== controlId
    || payload.mapping.requirementIdentifier !== requirementIdentifier) throw new ControlScopeError();
  return payload.mapping;
}

function importBody(access: WorkspaceAccess, source: ImportSource, requestId: string) {
  return JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...source });
}

export async function previewImport(access: WorkspaceAccess, source: ImportSource, requestId: string, signal: AbortSignal) {
  const { payload } = await requestControlResponse(`${packsPath}/imports/preview`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal, body: importBody(access, source, requestId),
  });
  if (!Array.isArray(payload.problems) || !Array.isArray(payload.requirements)) throw new ControlScopeError();
  return payload as unknown as ImportPreview;
}

export async function importPack(access: WorkspaceAccess, source: ImportSource, requestId: string, signal: AbortSignal) {
  const { payload } = await requestControlResponse(`${packsPath}/imports`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal, body: importBody(access, source, requestId),
  });
  if (!isPack(payload.pack) || payload.pack.origin !== "custom") throw new ControlScopeError();
  return payload.pack;
}

export type { ImportSource };

/**
 * Activates each pack in turn. A pack keeps its request ID across retries, so a retry after a lost answer replays
 * the write instead of recording a second one. Stops at the first failure; the packs before it stay active.
 */
export async function activatePacks(
  access: WorkspaceAccess, packs: readonly PackKey[], requestIds: Map<string, string>, signal: AbortSignal,
  onActivated?: (pack: PackSummary) => void,
): Promise<PackSummary[]> {
  const activated: PackSummary[] = [];
  for (const pack of packs) {
    const key = packKey(pack);
    const requestId = requestIds.get(key) ?? createRequestId();
    requestIds.set(key, requestId);
    const saved = await setActivation(access, pack, true, requestId, signal);
    activated.push(saved);
    onActivated?.(saved);
    requestIds.delete(key);
  }
  return activated;
}
