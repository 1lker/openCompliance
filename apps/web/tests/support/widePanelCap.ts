import type { Page } from "@playwright/test";

/** The wide side panel cap the theme defines (`--oc-panel-wide-max`), in pixels at the page's root font size. */
export async function widePanelCap(page: Page): Promise<number> {
  return page.evaluate(() => {
    const probe = document.createElement("div");
    probe.style.width = "var(--oc-panel-wide-max)";
    document.body.append(probe);
    const width = probe.getBoundingClientRect().width;
    probe.remove();
    return width;
  });
}
