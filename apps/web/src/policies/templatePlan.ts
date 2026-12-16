import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import type { StarterLibrary } from "../starter-controls/transport";
import type { PolicyTemplate } from "./templatesTransport";

/** A control the template names and the workspace has adopted, which the new draft is linked to. */
export type PlannedLink = { controlId: string; title: string };
/** A control the template names that belongs to an active framework and the workspace has not adopted yet. */
export type SkippedControl = { entryId: string; title: string };
/** A framework the workspace has active and the template serves, with the requirement codes it covers there. */
export type ServedFramework = { framework: string; edition: string; name: string; codes: string[] };

function packKey(framework: string, edition: string) {
  return `${framework}/${edition}`;
}

/**
 * What creating a draft from the template does with the workspace's controls: it links the adopted starter controls
 * the template names and lists unadopted controls only when they belong to an active framework. A starter control
 * the library no longer carries is not named.
 */
export function planTemplate(template: PolicyTemplate, library: StarterLibrary) {
  const entries = new Map(library.entries.map((entry) => [entry.id, entry]));
  const activePacks = new Set(
    library.packs
      .filter((pack) => pack.active)
      .map((pack) => packKey(pack.framework, pack.edition)),
  );
  const links: PlannedLink[] = [];
  const skipped: SkippedControl[] = [];
  for (const id of template.starterControls) {
    const entry = entries.get(id);
    if (!entry) continue;
    if (entry.status === "adopted" && entry.controlId !== null) {
      links.push({ controlId: entry.controlId, title: entry.title });
    } else if (
      activePacks.size > 0
      && entry.mappings.some((mapping) => activePacks.has(packKey(mapping.framework, mapping.edition)))
    ) {
      skipped.push({ entryId: id, title: entry.title });
    }
  }
  const frameworks: ServedFramework[] = [];
  for (const mapping of template.frameworkMappings) {
    const pack = library.packs.find((candidate) => candidate.active && candidate.framework === mapping.framework
      && candidate.edition === mapping.edition);
    if (!pack) continue;
    // A framework shipped in parts (SOC 2) is served once, its parts' codes together.
    const group = frameworkGroup(pack.framework, pack.name);
    const listed = group.part
      ? frameworks.find((served) => frameworkGroup(served.framework, served.name).key === group.key && served.edition === pack.edition)
      : undefined;
    if (listed) listed.codes = [...listed.codes, ...mapping.requirements];
    else frameworks.push({ framework: pack.framework, edition: pack.edition, name: group.name, codes: [...mapping.requirements] });
  }
  return { links, skipped, frameworks };
}

/** The template a required-policy row starts from: the one whose primary starter control is the row's. */
export function templateForEntry(templates: readonly PolicyTemplate[], entryId: string | undefined) {
  return entryId === undefined ? undefined : templates.find((template) => template.shippedPrimaryStarterControl === entryId);
}

/** The starter entry that was adopted as this control, if any. */
export function entryOfControl(library: StarterLibrary, controlId: string) {
  return library.entries.find((entry) => entry.controlId === controlId)?.id;
}
