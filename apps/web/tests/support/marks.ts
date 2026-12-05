import { expect, type Locator, type Page } from "@playwright/test";

export type Appearance = "light" | "dark" | "system";
export type MarkFormName = "file" | "monogram" | "fallback" | "name-only";
export type MarkStep = "md" | "lg";

const appearanceKey = "open-compliance.appearance";
/** The tokens `Mark` sizes a symbol by: an icon's `md` and `lg` steps. */
const stepTokens = { md: "--spacing-5", lg: "--spacing-6" } as const;

/** Sets the app's appearance mode, and the operating system's colour scheme the `system` mode follows. */
export async function setAppearance(page: Page, mode: Appearance, os: "light" | "dark" = "light") {
  await page.addInitScript(({ key, appearance }) => window.localStorage.setItem(key, JSON.stringify(appearance)),
    { key: appearanceKey, appearance: { mode, accent: "monochrome" } });
  await page.emulateMedia({ colorScheme: os });
}

/** What a design token resolves to on this page, as a height in px. */
export function tokenHeight(page: Page, token: string) {
  return page.evaluate((name) => {
    const probe = document.createElement("div");
    probe.style.position = "absolute";
    probe.style.blockSize = `var(${name})`;
    document.body.append(probe);
    const height = probe.getBoundingClientRect().height;
    probe.remove();
    return height;
  }, token);
}

/** The colour a design token resolves to on this page, as the browser computes it. */
export function tokenColor(page: Page, token: string) {
  return page.evaluate((name) => {
    const probe = document.createElement("span");
    probe.style.color = `var(${name})`;
    document.body.append(probe);
    const colour = getComputedStyle(probe).color;
    probe.remove();
    return colour;
  }, token);
}

/** The mark that holds a name: the nearest `Mark` around it. */
export const markOf = (name: Locator) => name.locator("xpath=ancestor::*[@data-mark][1]");

/**
 * One name drawn with its mark: the form the manifest decides, one symbol (a file's other appearance is
 * hidden), the symbol hidden from assistive technology, before the name, at the step's height, and never
 * taller than the name's own line.
 */
export async function expectMarked(name: Locator, form: MarkFormName, step: MarkStep = "md") {
  const page = name.page();
  const mark = markOf(name);
  await expect(mark).toHaveAttribute("data-mark", form);
  await expect(name).toBeVisible();
  const symbols = mark.locator(".oc-mark-tile, img:visible");
  if (form === "name-only") {
    await expect(mark.locator(".oc-mark-tile, img")).toHaveCount(0);
    return;
  }
  await expect(symbols).toHaveCount(1);
  const symbol = symbols.first();
  if (form === "file") await expect(symbol).toHaveAttribute("alt", "");
  else await expect(symbol).toHaveAttribute("aria-hidden", "true");

  // Both boxes are read in one step, so a drawer still sliding in cannot put them out of line.
  const { symbolBox, nameBox, lineBox } = await name.evaluate((element) => {
    const root = element.closest("[data-mark]")!;
    const drawn = [...root.querySelectorAll<HTMLElement>(".oc-mark-tile, img")].find((item) => getComputedStyle(item).display !== "none")!;
    return {
      symbolBox: drawn.getBoundingClientRect().toJSON() as DOMRect,
      nameBox: element.getBoundingClientRect().toJSON() as DOMRect,
      lineBox: root.querySelector(".oc-mark-name")!.getBoundingClientRect().toJSON() as DOMRect,
    };
  });
  // The mark comes first: beside the name, or above it when one word would not fit beside it.
  expect(symbolBox.x + symbolBox.width <= nameBox.x + 0.5 || symbolBox.y + symbolBox.height <= nameBox.y + 0.5).toBe(true);
  expect(symbolBox.height).toBeCloseTo(await tokenHeight(page, stepTokens[step]), 0);
  expect(symbolBox.height).toBeLessThanOrEqual(lineBox.height + 0.5);
}

/** A name and its mark lie inside the cell or the page they sit in, and the page does not scroll sideways. */
export async function expectContained(name: Locator) {
  const mark = markOf(name);
  const fit = await mark.evaluate((element) => {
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
  });
  expect(fit).toEqual({ insideContainer: true, insideViewport: true, nameFits: true, pageFits: true });
}
