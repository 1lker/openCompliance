import type { WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { isRevisionNumber } from "./controlChoices";
import { ControlScopeError, listControlsPage, type Control } from "./transport";

/**
 * One server answer for the control pickers. With no text it is the newest controls; with text it is the controls
 * whose title, objective or scope holds the text, by title, from the whole register. `hasMore` says the server holds
 * more of them than one answer shows. With `ownerMemberId` the answer holds only the controls that member owns.
 */
export async function searchControls(
  access: WorkspaceAccess,
  text: string,
  signal: AbortSignal,
  ownerMemberId?: string,
): Promise<{ controls: Control[]; hasMore: boolean }> {
  const q = text.trim();
  // The server refuses longer search text.
  if ([...q].length > TITLE_MAX) return { controls: [], hasMore: false };
  const { controls, hasMore } = await listControlsPage(access, {
    ...(q === "" ? {} : { q, sort: "title_asc" as const }),
    ...(ownerMemberId ? { owner: ownerMemberId } : {}),
  }, signal);
  if (controls.length > REGISTER_PAGE_SIZE
    || controls.some(({ id, revision }) => !isProgramRecordId(id) || !isRevisionNumber(revision))) {
    throw new ControlScopeError();
  }
  return { controls: controls.filter((control) => !control.retirement), hasMore };
}
