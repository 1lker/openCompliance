import { workspaceHref } from "../routes/paths";

/**
 * The one link to a control from another record. Without a revision it opens the control's current revision; with
 * one, it opens the current revision and says when it is newer than the revision the link was made from.
 */
export function controlHref(controlId: string, revision?: number): string {
  return workspaceHref("controls", revision === undefined ? { control: controlId } : { control: controlId, revision: String(revision) });
}
