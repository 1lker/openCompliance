import type { ConnectorSettingChange, ConnectorSettingField } from "./connectorSettings";

/** How many projects one Hetzner connection reads (`PROJECTS_MAX` in `apps/api/crates/hetzner`). */
const PROJECTS_MAX = 5;

/** The first project is what makes the connection one: it is replaced, never taken out. */
export const FIRST_PROJECT = 1;

const PROJECT_FIELD = /^OPEN_COMPLIANCE_HETZNER_(?:PROJECT|TOKEN)(?:_(\d))?(?:_FILE)?$/;

/** Which of the connection's projects a field belongs to. */
export function projectOf(field: ConnectorSettingField): number {
  return Number(PROJECT_FIELD.exec(field.key)?.[1] ?? FIRST_PROJECT);
}

/** What the administrator did to the list of projects in the open form. */
export type ProjectEdits = {
  /** Projects shown with empty fields. */
  added: ReadonlySet<number>;
  /** Saved projects taken out; one that is in `added` too is replaced by a new one. */
  removed: ReadonlySet<number>;
};

export const NO_PROJECT_EDITS: ProjectEdits = { added: new Set(), removed: new Set() };

function savedProjects(fields: readonly ConnectorSettingField[]): Set<number> {
  return new Set(fields.filter((field) => field.source !== "unset").map(projectOf));
}

/** The projects the form shows: the first, every saved one that was not taken out, and the added ones. */
function shownProjects(fields: readonly ConnectorSettingField[], edits: ProjectEdits): Set<number> {
  const kept = [...savedProjects(fields)].filter((project) => !edits.removed.has(project));
  return new Set([FIRST_PROJECT, ...kept, ...edits.added]);
}

/**
 * The fields of the shown projects. A shown project needs both its name and its token, though the server lists those
 * after the first as optional. `editable` leaves out what the server's environment sets.
 */
export function projectFields(fields: readonly ConnectorSettingField[], edits: ProjectEdits, editable: boolean): ConnectorSettingField[] {
  const shown = shownProjects(fields, edits);
  return fields
    .filter((field) => shown.has(projectOf(field)) && !(editable && field.source === "environment"))
    .map((field) => {
      if (field.source === "environment") return { ...field, optional: false };
      if (edits.removed.has(projectOf(field))) return { ...field, optional: false, source: "unset", value: undefined };
      // A name is needed even when one is saved, so an emptied one is asked for again. A kept token stays saved.
      return { ...field, optional: false, source: field.secret ? field.source : "unset" };
    });
}

/** The first project number with room for another project, or undefined when the connection is full. */
export function freeProject(fields: readonly ConnectorSettingField[], edits: ProjectEdits): number | undefined {
  const shown = shownProjects(fields, edits);
  return Array.from({ length: PROJECTS_MAX }, (_, index) => index + FIRST_PROJECT).find((project) => !shown.has(project));
}

/** Whether the form can take the project out: any but the first, unless the server's environment sets it. */
export function isRemovableProject(fields: readonly ConnectorSettingField[], project: number): boolean {
  return project !== FIRST_PROJECT && !fields.some((field) => projectOf(field) === project && field.source === "environment");
}

export function withProject(edits: ProjectEdits, project: number): ProjectEdits {
  return { ...edits, added: new Set([...edits.added, project]) };
}

export function withoutProject(fields: readonly ConnectorSettingField[], edits: ProjectEdits, project: number): ProjectEdits {
  return {
    added: new Set([...edits.added].filter((other) => other !== project)),
    removed: savedProjects(fields).has(project) ? new Set([...edits.removed, project]) : edits.removed,
  };
}

/** The changes that forget each saved project taken out and not filled in again. */
export function removedProjectChanges(fields: readonly ConnectorSettingField[], edits: ProjectEdits): ConnectorSettingChange[] {
  return fields
    .filter((field) => field.source === "app" && edits.removed.has(projectOf(field)) && !edits.added.has(projectOf(field)))
    .map((field) => ({ key: field.key, value: null }));
}
