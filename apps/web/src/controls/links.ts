import { hrefForViewSearch } from "../routes/paths";

/** The control's link as a view search, for the control page to replace its own address. */
export function controlSearch(controlId: string, revision?: number): string {
  const params = new URLSearchParams({ view: "controls", control: controlId });
  if (revision !== undefined) params.set("revision", String(revision));
  return `?${params}`;
}

/**
 * The one link to a control from another record. Without a revision it opens the control's current revision; with
 * one, it opens the current revision and says when it is newer than the revision the link was made from.
 */
export function controlHref(controlId: string, revision?: number): string {
  return hrefForViewSearch(controlSearch(controlId, revision));
}
