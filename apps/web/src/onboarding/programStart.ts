import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { invalidateControlData } from "../controls/useControlRegister";
import { isOutcomeUnknown } from "../data/queryClient";
import type { PackSummary } from "../framework-packs/transport";
import type { Language } from "../i18n";
import { linkPolicyControls, listPolicyControls } from "../policies/linksTransport";
import { invalidatePolicyData, policyLinkKeys } from "../policies/queries";
import { planTemplate } from "../policies/templatePlan";
import { startingDraft } from "../policies/templateProfile";
import { listPolicyTemplates, type PolicyTemplate } from "../policies/templatesTransport";
import { listPolicies, readPolicy, stateOfRevision, writePolicy, type PolicyDraft } from "../policies/transport";
import type { ProgramAnswers } from "../program-profile/transport";
import { riskRegisterKeys } from "../risk-register/queries";
import { sessionScopeKey } from "../shared/access";
import { apiErrorCode } from "../shared/apiError";
import { STALE_TIME } from "../shared/queryTiming";
import { withRequestTimeout } from "../shared/timeouts";
import { starterKeys } from "../starter-controls/queries";
import {
  adopt, initiallySelected, libraryPackKey, offeredEntries, readLibrary, type StarterLibrary,
} from "../starter-controls/transport";
import { starterRiskKeys } from "../starter-risks/queries";
import { adoptStarterRisks, readStarterRisks, type StarterRiskLibrary } from "../starter-risks/transport";
import { catalogFill, catalogMark } from "../vendors/catalog";
import { vendorKeys } from "../vendors/queries";
import { createVendor, listVendors, type CatalogVendor, type VendorFields } from "../vendors/transport";

/** What the drafts step can create, in the order it creates them: policies and risks link to the controls. */
export const PROGRAM_GROUPS = ["controls", "policies", "risks", "vendors"] as const;
export type ProgramGroup = (typeof PROGRAM_GROUPS)[number];
export type ProgramPicks = Record<ProgramGroup, readonly string[]>;
export const NO_PICKS: ProgramPicks = { controls: [], policies: [], risks: [], vendors: [] };

/** The policies a program starts with while no chosen framework names any. */
const BASE_POLICIES = ["information-security-policy", "access-control-policy", "incident-response-policy", "acceptable-use-policy"];

/** The risks almost every small company has. The library holds more; a short list gets read. */
const BASE_RISKS = [
  "former-staff-keep-access", "excessive-access", "stolen-credentials", "vendor-data-breach", "service-outage",
  "no-tested-recovery", "unpatched-systems", "data-leak-by-staff", "lost-or-stolen-device", "phishing",
  "slow-incident-response", "key-person-dependency",
];
const CODE_RISKS = ["leaked-secrets-in-code", "unreviewed-production-change"];
const CLOUD_RISKS = ["cloud-misconfiguration"];
const PERSONAL_DATA_RISKS = ["personal-data-breach-unreported", "data-kept-too-long"];

/** Vendors many companies use that the tools step does not ask about: offered, never ticked. */
const COMMON_VENDORS = [
  "slack", "notion", "linear", "atlassian", "figma", "zoom", "stripe", "hubspot", "sentry", "openai", "anthropic",
];

/** Which of the offered policy templates the chosen frameworks count as required, as the Policies page lists them. */
export function suggestedPolicies(templates: readonly PolicyTemplate[], packs: readonly PackSummary[]): string[] {
  const chosen = new Set(packs.map(libraryPackKey));
  const needed = templates.filter((template) => template.inShippedRequiredPolicies && template.frameworkMappings
    .some((mapping) => mapping.need !== "supporting_operational" && chosen.has(libraryPackKey(mapping))));
  return (needed.length ? needed : templates.filter(({ id }) => BASE_POLICIES.includes(id))).map(({ id }) => id);
}

export function suggestedRisks(library: StarterRiskLibrary, answers: ProgramAnswers): string[] {
  const ids = new Set([
    ...BASE_RISKS,
    ...(answers.codeHosts.length ? CODE_RISKS : []),
    ...(answers.cloudProviders.length ? CLOUD_RISKS : []),
    ...(answers.dataKinds.length ? PERSONAL_DATA_RISKS : []),
  ]);
  return library.entries.filter(({ id }) => ids.has(id)).map(({ id }) => id);
}

/** The catalog's vendors behind the tools the company named: a vendor carries the mark of the connector that reads it. */
export function suggestedVendors(vendors: readonly CatalogVendor[], tools: readonly string[]): string[] {
  return vendors.filter((vendor) => {
    const mark = catalogMark(vendor);
    return mark !== null && tools.includes(mark.id);
  }).map(({ id }) => id);
}

/** The vendors the step lists: the suggested ones first, then the common ones. */
export function offeredVendors(vendors: readonly CatalogVendor[], suggested: readonly string[]): CatalogVendor[] {
  const common = COMMON_VENDORS.filter((id) => !suggested.includes(id));
  return [...suggested, ...common].flatMap((id) => vendors.find((vendor) => vendor.id === id) ?? []);
}

/** What the registers already hold, so a second pass through the flow never offers it again. */
export type ProgramRecords = {
  policies: { templateId: string; policyId: string }[];
  /** Titles in lower case, so a policy written by hand or imported counts as well. */
  policyTitles: string[];
  catalogVendorIds: string[];
  vendorNames: string[];
};

/** What this setup has added so far, so that a corrected answer after a failed Finish finds its own records again. */
export type ProgramLedger = {
  controls: Set<string>;
  /** By template, every text this setup has sent: a draft that still has one of them was changed by nobody. */
  policies: Map<string, PolicyDraft[]>;
  risks: Set<string>;
  vendors: Set<string>;
};
export const newLedger = (): ProgramLedger => ({ controls: new Set(), policies: new Map(), risks: new Set(), vendors: new Set() });
export const ledgerPicks = (ledger: ProgramLedger): ProgramPicks => ({
  controls: [...ledger.controls], policies: [...ledger.policies.keys()], risks: [...ledger.risks], vendors: [...ledger.vendors],
});

/** Whether a policy made from the template, or one with its title in any language, is in the register. */
export function holdsPolicy(records: ProgramRecords, template: PolicyTemplate): boolean {
  return records.policies.some(({ templateId }) => templateId === template.id)
    || [template, ...template.translations].some(({ title }) => records.policyTitles.includes(title.trim().toLowerCase()));
}

async function readRecords(access: WorkspaceAccess, signal: AbortSignal): Promise<ProgramRecords> {
  const records: ProgramRecords = { policies: [], policyTitles: [], catalogVendorIds: [], vendorNames: [] };
  let before: string | null = null;
  do {
    const page = await listPolicies(access, before, withRequestTimeout(signal));
    records.policies.push(...page.items.flatMap(({ id, template }) => (template ? [{ templateId: template.id, policyId: id }] : [])));
    records.policyTitles.push(...page.items.map(({ title }) => title.trim().toLowerCase()));
    before = page.nextBefore;
  } while (before !== null);
  do {
    const page = await listVendors({ view: "all", search: "" }, before, withRequestTimeout(signal));
    for (const vendor of page.vendors.filter(({ status }) => status !== "ended")) {
      if (vendor.catalogVendorId) records.catalogVendorIds.push(vendor.catalogVendorId);
      records.vendorNames.push(vendor.name.toLowerCase());
    }
    before = page.nextBefore;
  } while (before !== null);
  return records;
}

export const programStartKeys = {
  records: (access: WorkspaceAccess) => ["program-start", ...sessionScopeKey(access), "records"] as const,
};

export function programRecordsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: programStartKeys.records(access),
    queryFn: ({ signal }) => readRecords(access, signal),
    staleTime: STALE_TIME.short,
  });
}

export function policyTemplatesQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: policyLinkKeys.templates(access),
    queryFn: ({ signal }) => listPolicyTemplates(access, withRequestTimeout(signal)),
    staleTime: STALE_TIME.short,
  });
}

/** The controls a program starts with: what the starter controls flow ticks for the same frameworks. */
export function startingControls(library: StarterLibrary, packs: readonly PackSummary[]): string[] {
  const keys = packs.map(libraryPackKey);
  return initiallySelected(library, offeredEntries(library, keys), keys);
}

/**
 * The vendor's name, service and links as the catalog has them. The data it receives, its role, the contracting entity
 * and the country depend on the company's own contract, so they stay open until a person states them for the approval.
 */
function vendorFields(access: WorkspaceAccess, vendor: CatalogVendor): VendorFields & { catalogVendorId: string } {
  const { name, service, website, trustPageUrl, securityPageUrl, subprocessorsUrl } = catalogFill(vendor);
  return {
    name,
    service,
    website: website || null,
    trustPageUrl: trustPageUrl || null,
    securityPageUrl: securityPageUrl || null,
    subprocessorsUrl: subprocessorsUrl || null,
    ownerMemberId: access.memberId,
    dataShared: null,
    processingRole: null,
    country: null,
    catalogVendorId: vendor.id,
  };
}

type PolicyText = Pick<PolicyDraft, "title" | "content">;
const sameText = (a: PolicyText, b: PolicyText) => a.title === b.title && a.content === b.content;

/** Writes the corrected text into a draft of an earlier try, unless somebody has worked on it since: changed its text or added a second language. */
async function rewriteDraft(
  access: WorkspaceAccess, policyId: string, draft: PolicyDraft, sent: PolicyDraft[], requestIdFor: (content: string) => string,
): Promise<void> {
  const { currentRevision: base } = await readPolicy(access, policyId, withRequestTimeout());
  if (base.revision !== 1 || base.secondText || stateOfRevision(base) !== "draft" || sameText(base, draft) || !sent.some((text) => sameText(base, text))) return;
  sent.push(draft);
  const write = { kind: "edit_draft", base, draft } as const;
  await writePolicy(access, write, requestIdFor(JSON.stringify([policyId, base.draftEdits, draft])), withRequestTimeout());
}

/**
 * Notes the entries as added by this setup before the answer is in, because a lost answer can still have added them.
 * A refusal adds none of them, for example when another administrator was first.
 */
async function noted(added: Set<string>, ids: readonly string[], add: () => Promise<unknown>): Promise<void> {
  for (const id of ids) added.add(id);
  try {
    await add();
  } catch (error) {
    if (!isOutcomeUnknown(error)) for (const id of ids) added.delete(id);
    throw error;
  }
}

/** Creates one record, or answers nothing when another administrator who finishes the setup at the same time was first. */
async function unlessHeld<T>(create: () => Promise<T>): Promise<T | undefined> {
  try {
    return await create();
  } catch (error) {
    if (apiErrorCode(error) !== "already_on_register") throw error;
    return undefined;
  }
}

/** Links the policy to the controls it is not linked to yet. Another administrator can link one in between: then it looks once more. */
async function linkMissingControls(
  access: WorkspaceAccess, policyId: string, controlIds: readonly string[], requestIdFor: (content: string) => string, isRetry = false,
): Promise<void> {
  const links = await listPolicyControls(access, policyId, withRequestTimeout());
  const linked = new Set(links.filter(({ unlinkedAt }) => unlinkedAt === null).map(({ controlId }) => controlId));
  const missing = controlIds.filter((id) => !linked.has(id));
  if (!missing.length) return;
  try {
    await linkPolicyControls(access, policyId, missing, requestIdFor(`${policyId}:${missing.join()}`), withRequestTimeout());
  } catch (error) {
    if (isRetry || apiErrorCode(error) !== "control_already_linked") throw error;
    await linkMissingControls(access, policyId, controlIds, requestIdFor, true);
  }
}

/** What this setup added that is no longer picked, as far as the registers hold it: a try can fail before it adds anything. */
async function leftovers(
  access: WorkspaceAccess, picks: ProgramPicks, ledger: ProgramLedger, held: ProgramRecords | undefined,
): Promise<ProgramPicks> {
  const added = ledgerPicks(ledger);
  const unpicked = (group: ProgramGroup) => added[group].filter((id) => !picks[group].includes(id));
  const [controls, risks] = [unpicked("controls"), unpicked("risks")];
  const heldControls = controls.length
    ? new Set((await readLibrary(access, withRequestTimeout())).entries.flatMap(({ id, status }) => (status === "adopted" ? [id] : []))) : undefined;
  const heldRisks = risks.length
    ? new Set((await readStarterRisks(access, "en", withRequestTimeout())).entries.flatMap(({ id, riskId }) => (riskId ? [id] : []))) : undefined;
  return {
    controls: controls.filter((id) => heldControls?.has(id)),
    policies: unpicked("policies").filter((id) => held?.policies.some(({ templateId }) => templateId === id)),
    risks: risks.filter((id) => heldRisks?.has(id)),
    vendors: unpicked("vendors").filter((id) => held?.catalogVendorIds.includes(id)),
  };
}

/**
 * Creates the picked records through the routes each register already has. The registers are read again first, so a
 * retry after a failure, also one whose answer was lost, creates only what is missing. `requestIdFor` answers the same
 * ID for the same content. Answers what an earlier try added that is no longer picked: a register keeps its records,
 * so the setup names them instead of taking them out.
 */
export async function createProgram(access: WorkspaceAccess, queryClient: QueryClient, {
  picks, ledger, packs, templates, vendors, answers, workspaceName, language, requestIdFor,
}: {
  picks: ProgramPicks;
  ledger: ProgramLedger;
  packs: readonly PackSummary[];
  templates: readonly PolicyTemplate[];
  vendors: readonly CatalogVendor[];
  answers: ProgramAnswers;
  workspaceName: string;
  /** The language the drafts are written in, where the texts have it. */
  language: Language;
  requestIdFor: (content: string) => string;
}): Promise<ProgramPicks> {
  const signal = () => withRequestTimeout();
  try {
    let library = picks.controls.length || picks.policies.length ? await readLibrary(access, signal()) : undefined;
    if (library && picks.controls.length) {
      const entryIds = startingControls(library, packs).filter((id) => picks.controls.includes(id));
      if (entryIds.length) {
        const input = { libraryVersion: library.version, packs: packs.map(libraryPackKey), entryIds, shownEntryIds: entryIds, ownerMemberId: access.memberId };
        await noted(ledger.controls, entryIds, () => adopt(access, { ...input, requestId: requestIdFor(JSON.stringify(input)) }, signal()));
        library = await readLibrary(access, signal());
      }
    }
    if (picks.risks.length) {
      const riskLanguage = language === "tr" ? "tr" : "en";
      const risks = await readStarterRisks(access, riskLanguage, signal());
      const entryIds = risks.entries.filter(({ id, riskId }) => riskId === null && picks.risks.includes(id)).map(({ id }) => id);
      if (entryIds.length) {
        const input = { language: riskLanguage, libraryVersion: risks.version, entryIds, ownerMemberId: access.memberId, asDrafts: true };
        await noted(ledger.risks, entryIds, () => adoptStarterRisks(access, { ...input, requestId: requestIdFor(JSON.stringify(input)) }, signal()));
      }
    }
    // Only what others have not added is offered, so a picked record that is there now came from this setup.
    const held = picks.policies.length || picks.vendors.length || ledger.policies.size || ledger.vendors.size
      ? await readRecords(access, signal()) : undefined;
    for (const template of templates.filter(({ id }) => picks.policies.includes(id) || ledger.policies.has(id))) {
      const isPicked = picks.policies.includes(template.id);
      const start = startingDraft({ shipped: template, language, answers, workspaceName });
      if (!start) continue;
      const heldId = (records: ProgramRecords | undefined) => records?.policies.find(({ templateId }) => templateId === template.id)?.policyId;
      let policyId = heldId(held);
      const sent = ledger.policies.get(template.id);
      if (policyId && sent) await rewriteDraft(access, policyId, start.draft, sent, requestIdFor);
      if (!isPicked) continue;
      if (!policyId) {
        // Noted before the answer is in: a lost answer can still have added it.
        ledger.policies.set(template.id, [...(sent ?? []), start.draft]);
        policyId = await unlessHeld(async () => (await writePolicy(access, { kind: "create", ...start, onlyIfNew: true }, requestIdFor(JSON.stringify(start)), signal())).policyId);
      }
      if (!policyId) {
        ledger.policies.delete(template.id);
        policyId = heldId(await readRecords(access, signal()));
      }
      if (!policyId || !library) continue;
      const controlIds = planTemplate(template, library).links.map(({ controlId }) => controlId);
      if (controlIds.length) await linkMissingControls(access, policyId, controlIds, requestIdFor);
    }
    for (const vendor of vendors.filter(({ id }) => picks.vendors.includes(id) && !held?.catalogVendorIds.includes(id))) {
      const fields = vendorFields(access, vendor);
      ledger.vendors.add(vendor.id);
      const added = await unlessHeld(() => createVendor(access, requestIdFor(JSON.stringify(fields)), { ...fields, onlyIfNew: true }, signal()));
      if (!added) ledger.vendors.delete(vendor.id);
    }
    return await leftovers(access, picks, ledger, held);
  } finally {
    void queryClient.invalidateQueries({ queryKey: programStartKeys.records(access), exact: true });
    invalidateControlData(queryClient, access);
    invalidatePolicyData(queryClient, access);
    void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
    for (const locale of ["en", "tr"]) void queryClient.invalidateQueries({ queryKey: starterRiskKeys.library(access, locale), exact: true });
    void queryClient.invalidateQueries({ queryKey: vendorKeys.suggestions(access), exact: true });
  }
}
