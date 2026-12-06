import type { StarterLibrary } from "../starter-controls/transport";
import type { PolicyTemplate } from "./templatesTransport";

/** A control the template names and the workspace has adopted, which the new draft is linked to. */
export type PlannedLink = { controlId: string; title: string };
/** A control the template names that the workspace has not adopted, so the draft is not linked to it. */
export type SkippedControl = { entryId: string; title: string };
/** A framework the workspace has active and the template serves, with the requirement codes it covers there. */
export type ServedFramework = { framework: string; edition: string; name: string; codes: string[] };

/**
 * What creating a draft from the template does with the workspace's controls: it links the adopted starter controls
 * the template names and lists the others as not linked. A starter control the library no longer carries is not named.
 */
export function planTemplate(template: PolicyTemplate, library: StarterLibrary) {
  const entries = new Map(library.entries.map((entry) => [entry.id, entry]));
  const links: PlannedLink[] = [];
  const skipped: SkippedControl[] = [];
  for (const id of template.starterControls) {
    const entry = entries.get(id);
    if (!entry) continue;
    if (entry.status === "adopted" && entry.controlId !== null) links.push({ controlId: entry.controlId, title: entry.title });
    else skipped.push({ entryId: id, title: entry.title });
  }
  const frameworks: ServedFramework[] = [];
  for (const mapping of template.frameworkMappings) {
    const pack = library.packs.find((candidate) => candidate.active && candidate.framework === mapping.framework
      && candidate.edition === mapping.edition);
    if (pack) frameworks.push({ framework: pack.framework, edition: pack.edition, name: pack.name, codes: mapping.requirements });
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
