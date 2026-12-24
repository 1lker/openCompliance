import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** Query keys of evidence items, scoped to the signed-in session. */
export const evidenceItemKeys = {
  all: (access: WorkspaceAccess) => ["evidence-items", ...sessionScopeKey(access)] as const,
  control: (access: WorkspaceAccess, controlId: string) =>
    [...evidenceItemKeys.all(access), "control", controlId] as const,
  everyTests: (access: WorkspaceAccess) => [...evidenceItemKeys.all(access), "tests"] as const,
  tests: (access: WorkspaceAccess, controlId: string) =>
    [...evidenceItemKeys.everyTests(access), controlId] as const,
  libraryChanges: (access: WorkspaceAccess, controlId: string) =>
    [...evidenceItemKeys.all(access), "library-changes", controlId] as const,
  recordChoices: (access: WorkspaceAccess, controlId: string) =>
    [...evidenceItemKeys.all(access), "record-choices", controlId] as const,
  /** The revisions of one item, or without an item ID of every item of the control. */
  history: (access: WorkspaceAccess, controlId: string, itemId?: string) =>
    [...evidenceItemKeys.all(access), "history", controlId, ...(itemId ? [itemId] : [])] as const,
};
