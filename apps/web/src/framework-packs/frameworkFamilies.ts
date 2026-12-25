import { translate } from "../i18n/controlsFrameworks";
import type { components } from "../generated/schema";
import { packKey, type PackSummary } from "./transport";

type ReadinessFigure = components["schemas"]["ReadinessFigure"];

/** One optional part of a framework that is shipped as its own pack, such as a SOC 2 Trust Services Category. */
export type FamilyPart = { framework: string; label: string; description: string };

/**
 * A framework whose source splits it into one required part and optional ones that widen its scope. Each part ships
 * as its own pack, so requirements, mappings and readiness stay per part; the Frameworks page shows the framework
 * once, with the required part always included and the optional ones switched on or off inside it.
 */
export type FrameworkFamily = {
  id: string;
  name: string;
  description: string;
  /** What the optional parts are called ("Trust Services Categories"). */
  partsLabel: string;
  /** What one optional part is called ("Trust Services Category"). */
  partLabel: string;
  base: FamilyPart;
  optional: readonly FamilyPart[];
};

export const SOC2: FrameworkFamily = {
  id: "aicpa-soc2",
  get name() { return translate("soc2"); },
  get description() { return translate("trustServicesCriteriaForServiceOrganizations"); },
  get partsLabel() { return translate("trustServicesCategories"); },
  get partLabel() { return translate("trustServicesCategory"); },
  base: { framework: "aicpa-soc2-security", get label() { return translate("security"); }, get description() { return translate("commonCriteriaAlwaysInScope"); } },
  optional: [
    { framework: "aicpa-soc2-availability", get label() { return translate("availability"); }, get description() { return translate("serviceUptimeAndRecovery"); } },
    { framework: "aicpa-soc2-confidentiality", get label() { return translate("confidentiality"); }, get description() { return translate("protectingConfidentialData"); } },
    { framework: "aicpa-soc2-processing-integrity", get label() { return translate("processingIntegrity"); }, get description() { return translate("accurateCompleteProcessing"); } },
    { framework: "aicpa-soc2-privacy", get label() { return translate("privacy"); }, get description() { return translate("handlingPersonalInformation"); } },
  ],
};

export const FAMILIES: readonly FrameworkFamily[] = [SOC2];

/** One part of a family with the pack this workspace has for it, when the pack is listed. */
export type FamilyMember = FamilyPart & { pack?: PackSummary; required: boolean };

/** A family as the Frameworks page shows it: every part, the packs behind them and whether any is active. */
export type FamilyEntry = {
  kind: "family";
  key: string;
  family: FrameworkFamily;
  members: FamilyMember[];
  /** The parts whose pack is active, the required one first. */
  active: FamilyMember[];
  /** The required part's pack: the page it opens and the edition it shows. */
  base?: PackSummary;
};

export type PackEntry = { kind: "pack"; key: string; pack: PackSummary };

export type FrameworkEntry = FamilyEntry | PackEntry;

function familyOf(pack: PackSummary) {
  if (pack.origin !== "shipped") return undefined;
  return FAMILIES.find((family) =>
    family.base.framework === pack.framework || family.optional.some((part) => part.framework === pack.framework));
}

/** The family a shipped pack belongs to, and the part it is, for pages that show one pack of a family. */
export function familyPart(pack: Pick<PackSummary, "origin" | "framework">) {
  if (pack.origin !== "shipped") return undefined;
  for (const family of FAMILIES) {
    if (family.base.framework === pack.framework) return { family, part: family.base, required: true };
    const part = family.optional.find((candidate) => candidate.framework === pack.framework);
    if (part) return { family, part, required: false };
  }
  return undefined;
}

/**
 * The editions in use or on offer. One that a later edition replaced is left out, so a list names every framework
 * once; the later edition's page links to it.
 */
export function currentEditions<T extends Pick<PackSummary, "superseded">>(packs: readonly T[]): T[] {
  return packs.filter((pack) => !pack.superseded);
}

/**
 * The packs as the page lists them: every pack outside a family as itself, and each family once, at the place of its
 * first pack, with its parts in the family's order. Only current editions are listed, one of each part.
 */
export function frameworkEntries(packs: readonly PackSummary[]): FrameworkEntry[] {
  const entries: FrameworkEntry[] = [];
  const seen = new Set<string>();
  const current = currentEditions(packs);
  for (const pack of current) {
    const family = familyOf(pack);
    if (!family) {
      entries.push({ kind: "pack", key: packKey(pack), pack });
      continue;
    }
    if (seen.has(family.id)) continue;
    seen.add(family.id);
    const find = (framework: string) => {
      const editions = current.filter((candidate) => candidate.origin === "shipped" && candidate.framework === framework);
      return editions.find((candidate) => candidate.active) ?? editions[0];
    };
    const members: FamilyMember[] = [
      { ...family.base, pack: find(family.base.framework), required: true },
      ...family.optional.map((part) => ({ ...part, pack: find(part.framework), required: false })),
    ];
    entries.push({
      kind: "family",
      key: `family:${family.id}`,
      family,
      members,
      active: members.filter((member) => member.pack?.active),
      base: members[0]?.pack,
    });
  }
  return entries;
}

export function isEntryActive(entry: FrameworkEntry) {
  return entry.kind === "pack" ? entry.pack.active : entry.active.length > 0;
}

/** Every requirement of the entry's active parts, or of all its parts when none is active. */
export function entryRequirementCount(entry: FrameworkEntry) {
  if (entry.kind === "pack") return entry.pack.requirementCount;
  const counted = entry.active.length ? entry.active : entry.members;
  return counted.reduce((sum, member) => sum + (member.pack?.requirementCount ?? 0), 0);
}

export function entryMappedCount(entry: FrameworkEntry) {
  if (entry.kind === "pack") return entry.pack.mappedRequirementCount;
  return entry.active.reduce((sum, member) => sum + (member.pack?.mappedRequirementCount ?? 0), 0);
}

/**
 * One readiness figure for the entry: a pack's own, or the sum of a family's active parts, its percentage rounded
 * down as the API rounds one pack's. Absent while no part has a figure.
 */
export function entryReadiness(entry: FrameworkEntry): ReadinessFigure | undefined {
  if (entry.kind === "pack") return entry.pack.readiness ?? undefined;
  const figures = entry.active.flatMap((member) => (member.pack?.readiness ? [member.pack.readiness] : []));
  if (!figures.length) return undefined;
  const sum = (pick: (figure: ReadinessFigure) => number) => figures.reduce((total, figure) => total + pick(figure), 0);
  const met = sum((figure) => figure.met);
  const applicable = sum((figure) => figure.applicable);
  return {
    met,
    applicable,
    notMet: sum((figure) => figure.notMet),
    dueSoon: sum((figure) => figure.dueSoon),
    notApplicable: sum((figure) => figure.notApplicable),
    percent: applicable > 0 ? Math.floor((met * 100) / applicable) : null,
  };
}

export function entryName(entry: FrameworkEntry) {
  return entry.kind === "pack" ? entry.pack.name : entry.family.name;
}

/** The pack whose mark and page stand for the entry. */
export function entryPack(entry: FrameworkEntry) {
  if (entry.kind === "pack") return entry.pack;
  // An active family opens its first active part: Security, or the category that is on when Security is not.
  return entry.active[0]?.pack ?? entry.base ?? entry.members.find((member) => member.pack)?.pack;
}

/** A pack's name where packs are listed one by one: a family's part as `SOC 2 · Availability`, any other pack by its name. */
export function packListName(pack: Pick<PackSummary, "origin" | "framework" | "name">) {
  const found = familyPart(pack);
  return found ? `${found.family.name} · ${found.part.label}` : pack.name;
}

/**
 * The family a framework slug belongs to, for data that names a pack's framework without its origin (test
 * requirements, control references, Trust Center entries). Only shipped packs use these slugs.
 */
export function familyOfFramework(framework: string) {
  return familyPart({ origin: "shipped", framework });
}

/**
 * The framework a pack's framework slug is listed under: a family's id and name for any of its parts, the slug and
 * the given name otherwise. Lists that group or filter by framework use it so a family shows once.
 */
export function frameworkGroup(framework: string, name: string) {
  const found = familyOfFramework(framework);
  return found ? { key: found.family.id, name: found.family.name, part: found.part.label } : { key: framework, name, part: undefined };
}

/** Every framework slug a group key stands for: a family's parts, or the slug itself. */
export function groupFrameworks(key: string): readonly string[] {
  const family = FAMILIES.find((candidate) => candidate.id === key);
  return family ? [family.base.framework, ...family.optional.map((part) => part.framework)] : [key];
}

/** A family's parts in order, the required one first. */
export function familyParts(family: FrameworkFamily): readonly FamilyPart[] {
  return [family.base, ...family.optional];
}

/** The framework a pack belongs to, by name: a family's name for any of its parts, the pack's own name otherwise. */
export function frameworkName(pack: Pick<PackSummary, "origin" | "framework" | "name">) {
  return familyPart(pack)?.family.name ?? pack.name;
}

/**
 * Packs as a picker offers frameworks: each family once, as its required part's pack (or its first listed part),
 * named by the family; every other pack as itself. An edition that a later one replaced is not offered.
 */
export function frameworkPickerPacks<T extends Pick<PackSummary, "origin" | "framework" | "name" | "superseded">>(packs: readonly T[]): T[] {
  const picked: T[] = [];
  const families = new Set<string>();
  const current = currentEditions(packs);
  for (const pack of current) {
    const found = familyPart(pack);
    if (!found) {
      picked.push(pack);
      continue;
    }
    if (families.has(found.family.id)) continue;
    families.add(found.family.id);
    const parts = current.filter((candidate) => familyPart(candidate)?.family.id === found.family.id);
    picked.push(parts.find((candidate) => familyPart(candidate)?.required) ?? pack);
  }
  return picked;
}

/**
 * The names of mapped framework packs as frameworks, each once: the parts of a framework shipped in parts (SOC 2)
 * read as that framework. A pack without its framework identifier keeps its own name.
 */
export function frameworkNames(packs: readonly { name: string; slug?: string; origin?: PackSummary["origin"] }[]): string[] {
  const names: string[] = [];
  for (const pack of packs) {
    const found = pack.slug && pack.origin ? familyPart({ origin: pack.origin, framework: pack.slug }) : undefined;
    const name = found?.family.name ?? pack.name;
    if (!names.includes(name)) names.push(name);
  }
  return names;
}
