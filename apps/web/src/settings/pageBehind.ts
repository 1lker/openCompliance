import { copyShellMain, type PageCopy } from "../ui/SettingsDialog";
import { isSettingsDialogPath, isSettingsRootPath } from "./sections";

/**
 * The page Settings opened over: where closing the dialog returns, and a still copy of what that page showed, drawn
 * dimmed behind the dialog. The copy is taken from the shell's main region just before the router leaves the page,
 * so it is the page exactly as the person left it, scroll positions included.
 */
export type PageBehind = {
  /** Path, search and hash of the page Settings opened over. */
  readonly href: string;
  /** Still copy of that page's content; absent when the page could not be read. */
  readonly copy: PageCopy | null;
  /** Whether the person asked for Settings itself rather than one of its sections, so a phone sheet starts on the list. */
  readonly openedAtList: boolean;
};

let pageBehind: PageBehind | null = null;

/** The page Settings is open over, or null when Settings was loaded directly. */
export function readPageBehind(): PageBehind | null {
  return pageBehind;
}

/**
 * Called before every router navigation. Leaving a page for Settings records that page; moving between Settings
 * sections keeps it; leaving Settings forgets it.
 */
export function notePageBehindNavigation(
  from: { pathname: string; href: string } | undefined,
  to: { pathname: string },
): void {
  if (!isSettingsDialogPath(to.pathname)) {
    pageBehind = null;
    return;
  }
  if (!from || isSettingsDialogPath(from.pathname)) return;
  // Settings' own address moves on to its first section from the same page: that step keeps what the first one noted.
  const openedAtList = isSettingsRootPath(to.pathname) || (pageBehind?.href === from.href && pageBehind.openedAtList);
  pageBehind = { href: from.href, copy: copyShellMain(), openedAtList };
}
