/** Returns the scroll container of the drawer that holds `node` to its top, as a stepped drawer does when it shows another step. */
export function scrollDrawerToTop(node: HTMLElement | null) {
  let parent = node?.parentElement ?? null;
  while (parent) {
    if (parent.scrollTop > 0) parent.scrollTop = 0;
    if (parent.tagName === "DIALOG") break;
    parent = parent.parentElement;
  }
}
