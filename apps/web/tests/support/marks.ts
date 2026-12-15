import { expect, type Locator, type Page } from "@playwright/test";
import { connectorMarks, frameworkMarks, scannerMarks, vendorMarks, type MarkKind } from "../../src/ui/marks/manifest";

export type Appearance = "light" | "dark" | "system";
export type MarkFormName = "file" | "monogram" | "tile" | "fallback";

const appearanceKey = "open-compliance.appearance";

/**
 * The form of mark the manifest decides for one framework or connector: the owner's file, our own text tile or
 * glyph tile, or the neutral tile for an id it does not know. Specs ask the manifest instead of naming a form, so
 * an owner's file added or withdrawn there changes no spec.
 */
export function manifestForm(kind: MarkKind, id: string): MarkFormName {
  const decisions: Record<string, { decision: "file" | "tile" | "monogram" }> =
    kind === "framework" ? frameworkMarks
      : kind === "connector" ? connectorMarks
        : kind === "scanner" ? scannerMarks
          : vendorMarks;
  return Object.hasOwn(decisions, id) ? decisions[id]!.decision : "fallback";
}

/** Sets the app's appearance mode, and the operating system's colour scheme the `system` mode follows. */
export async function setAppearance(page: Page, mode: Appearance, os: "light" | "dark" = "light") {
  await page.addInitScript(({ key, appearance }) => window.localStorage.setItem(key, JSON.stringify(appearance)),
    { key: appearanceKey, appearance: { mode, accent: "monochrome" } });
  await page.emulateMedia({ colorScheme: os });
}

/** The mark that holds a name: the nearest `Mark` around it. */
export const markOf = (name: Locator) => name.locator("xpath=ancestor::*[@data-mark][1]");

/** A name and its mark lie inside the cell or the page they sit in, and the page does not scroll sideways. */
export async function expectContained(name: Locator) {
  await expect(name).toBeVisible();
  const mark = markOf(name);
  await expect.poll(() => mark.evaluate(async (element) => {
    await document.fonts.ready;
    const root = document.documentElement;
    const container = element.closest("td, [role='cell'], main")?.getBoundingClientRect();
    const label = element.querySelector(".oc-mark-name");
    const right = Math.max(element.getBoundingClientRect().right, label?.getBoundingClientRect().right ?? 0);
    return {
      insideContainer: container ? right <= container.right + 0.5 : true,
      insideViewport: right <= root.clientWidth + 0.5,
      nameFits: label ? label.scrollWidth <= label.clientWidth + 0.5 : true,
      pageFits: root.scrollWidth <= root.clientWidth,
    };
  })).toEqual({ insideContainer: true, insideViewport: true, nameFits: true, pageFits: true });
}
