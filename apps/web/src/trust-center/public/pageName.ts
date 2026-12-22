/** The title the server gives a Trust Center its organisation has not named (`trust_center.rs`). */
const DEFAULT_TITLE = "Trust Center";

/**
 * Whether the title is still the page's own name rather than the organisation's. The bar then leaves out the line under
 * it, so the page does not say the same words three times.
 */
export function namesThePage(title: string, trustCenter: string) {
  return [DEFAULT_TITLE, trustCenter].includes(title.trim());
}
