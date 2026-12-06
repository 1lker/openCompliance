import { expect, type Locator, type Page } from "@playwright/test";
import { connectorMarks, frameworkMarks, markAssets, type MarkKind } from "../../src/ui/marks/manifest";

export type Appearance = "light" | "dark" | "system";
export type MarkFormName = "file" | "monogram" | "tile" | "fallback";
export type MarkStep = "md" | "lg";

const appearanceKey = "open-compliance.appearance";
/** The tokens `Mark` sizes its slot by: an icon's `md` and `lg` steps. */
const stepTokens = { md: "--spacing-5", lg: "--spacing-6" } as const;
/** An owner's file sits inside its slot one token step smaller. */
const fileTokens = { md: "--spacing-4", lg: "--spacing-5" } as const;
/** The forms that fill a square slot as wide as it is high; a text tile is as wide as its text, and a framework's file is as wide as the file is. */
const squareForms: MarkFormName[] = ["tile", "fallback"];

/**
 * The form of mark the manifest decides for one framework or connector: the owner's file, our own text tile or
 * glyph tile, or the neutral tile for an id it does not know. Specs ask the manifest instead of naming a form, so
 * an owner's file added or withdrawn there changes no spec.
 */
export function manifestForm(kind: MarkKind, id: string): MarkFormName {
  const decisions: Record<string, { decision: "file" | "tile" | "monogram" }> = kind === "framework" ? frameworkMarks : connectorMarks;
  return Object.hasOwn(decisions, id) ? decisions[id]!.decision : "fallback";
}

/** The appearances the owner's files for one id are drawn in: `any` for one file that reads on both, otherwise `light` and `dark`. */
export function manifestThemes(kind: MarkKind, id: string) {
  return markAssets.filter((asset) => asset.kind === kind && asset.id === id).map((asset) => asset.theme);
}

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
 * One name drawn with its mark: the form the manifest decides, one symbol (a tile, or a file's slot with the
 * file of this appearance in it), the symbol hidden from assistive technology, before the name, at the step's
 * height, never taller than the name's own line. A connector's symbol is a square as wide as it is high, and a
 * file sits centred inside its slot, one token step smaller.
 */
export async function expectMarked(name: Locator, form: MarkFormName, step: MarkStep = "md") {
  const page = name.page();
  const mark = markOf(name);
  await expect(mark).toHaveAttribute("data-mark", form);
  await expect(name).toBeVisible();
  const symbols = mark.locator(".oc-mark-tile, .oc-mark-slot");
  await expect(symbols).toHaveCount(1);
  const symbol = symbols.first();
  // A file for one appearance, or two files of which this appearance draws one.
  const connector = await mark.evaluate((root) => root.querySelector(".oc-mark-square") !== null);
  if (form === "file") {
    expect([1, 2]).toContain(await symbol.locator("img").count());
    await expect(symbol.locator("img:visible")).toHaveCount(1);
    await expect(symbol.locator("img:visible")).toHaveAttribute("alt", "");
  } else {
    await expect(symbol).toHaveAttribute("aria-hidden", "true");
  }
  if (form === "tile") await expect(symbol.locator("svg")).toHaveCount(1);

  // A heading, a paragraph, a button, a label or a span holds phrasing content only, and Astryx wraps a rich label in a span: a mark there
  // draws spans, never the divs it draws elsewhere.
  const markup = await mark.evaluate((root) => ({
    phrasingOnly: root.parentElement?.closest("span, p, h1, h2, h3, h4, h5, h6, button, label") != null,
    root: root.tagName,
    name: root.querySelector(":scope > .oc-mark-name")?.tagName,
  }));
  if (markup.phrasingOnly) expect(markup).toMatchObject({ root: "SPAN", name: "SPAN" });

  // Every box is read in one step, so a drawer still sliding in cannot put them out of line.
  const { symbolBox, imageBox, nameBox, lineBox } = await name.evaluate((element) => {
    const root = element.closest("[data-mark]")!;
    const slot = root.querySelector<HTMLElement>(".oc-mark-tile, .oc-mark-slot")!;
    const image = [...slot.querySelectorAll<HTMLElement>("img")].find((item) => getComputedStyle(item).display !== "none");
    return {
      symbolBox: slot.getBoundingClientRect().toJSON() as DOMRect,
      imageBox: (image?.getBoundingClientRect().toJSON() ?? null) as DOMRect | null,
      nameBox: element.getBoundingClientRect().toJSON() as DOMRect,
      lineBox: root.querySelector(".oc-mark-name")!.getBoundingClientRect().toJSON() as DOMRect,
    };
  });
  // The mark comes first: beside the name, or above it when one word would not fit beside it.
  expect(symbolBox.x + symbolBox.width <= nameBox.x + 0.5 || symbolBox.y + symbolBox.height <= nameBox.y + 0.5).toBe(true);
  const slotSize = await tokenHeight(page, stepTokens[step]);
  expect(symbolBox.height).toBeCloseTo(slotSize, 0);
  // A connector's file sits in the square slot every connector shares; a framework's file is as wide as the file is.
  if (squareForms.includes(form) || (form === "file" && connector)) expect(symbolBox.width).toBeCloseTo(slotSize, 0);
  expect(symbolBox.height).toBeLessThanOrEqual(lineBox.height + 0.5);

  if (form === "file") {
    expect(imageBox).not.toBeNull();
    const image = imageBox!;
    expect(image.height).toBeCloseTo(await tokenHeight(page, fileTokens[step]), 0);
    expect(image.width).toBeLessThanOrEqual(symbolBox.width + 0.5);
    expect(image.x + image.width / 2).toBeCloseTo(symbolBox.x + symbolBox.width / 2, 0);
    expect(image.y + image.height / 2).toBeCloseTo(symbolBox.y + symbolBox.height / 2, 0);
  }
}

/**
 * Names in one list of connectors: every name starts at the same place, and every mark is the square slot of
 * the step, whatever form it takes, so no name is pushed along by a wider mark and none stands without one.
 * `names` are the text or link of each name, one per row.
 */
export async function expectConnectorSlotsAligned(names: Locator[], step: MarkStep = "md") {
  const page = names[0]?.page();
  if (!page || names.length < 2) throw new Error("A list needs at least two names to line up");
  const rows = await Promise.all(names.map((name) => name.evaluate((element) => {
    const slot = element.closest("[data-mark]")?.querySelector(".oc-mark-tile, .oc-mark-slot");
    const box = slot?.getBoundingClientRect();
    return { start: element.getBoundingClientRect().x, slot: box ? { width: box.width, height: box.height } : null };
  })));
  const starts = rows.map((row) => row.start);
  for (const start of starts) expect(start).toBeCloseTo(starts[0] ?? -1, 0);
  const size = await tokenHeight(page, stepTokens[step]);
  for (const row of rows) {
    expect(row.slot).not.toBeNull();
    expect(row.slot?.width).toBeCloseTo(size, 0);
    expect(row.slot?.height).toBeCloseTo(size, 0);
  }
}

/**
 * A name that runs to more than one line keeps its mark beside its first line: the middle of the mark lies on
 * the middle of that line, never at the middle of the whole name, and every line of the name starts after the
 * mark, so the name continues beside it and not under it. `wraps` asks that the name does run to more than one line.
 */
export async function expectLevelWithFirstLine(name: Locator, { wraps = false } = {}) {
  const { slot, lines } = await name.evaluate((element) => {
    const root = element.closest("[data-mark]")!;
    const box = root.querySelector(".oc-mark-tile, .oc-mark-slot")!.getBoundingClientRect();
    // One rectangle per line of text: the lines of every text node inside the name.
    const rects: { top: number; bottom: number; left: number }[] = [];
    const walker = document.createTreeWalker(root.querySelector(".oc-mark-name")!, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!node.textContent?.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      for (const rect of range.getClientRects()) rects.push({ top: rect.top, bottom: rect.bottom, left: rect.left });
    }
    const tops = [...new Set(rects.map((rect) => Math.round(rect.top)))].sort((a, b) => a - b);
    return {
      slot: { top: box.top, bottom: box.bottom, right: box.right },
      lines: tops.map((top) => {
        const line = rects.filter((rect) => Math.round(rect.top) === top);
        return { top: line[0]!.top, bottom: line[0]!.bottom, left: Math.min(...line.map((rect) => rect.left)) };
      }),
    };
  });
  expect(lines.length).toBeGreaterThan(0);
  if (wraps) expect(lines.length).toBeGreaterThan(1);
  const first = lines[0]!;
  const middle = (slot.top + slot.bottom) / 2;
  expect(middle).toBeGreaterThanOrEqual(first.top);
  expect(middle).toBeLessThanOrEqual(first.bottom);
  expect(Math.abs(middle - (first.top + first.bottom) / 2)).toBeLessThanOrEqual(1);
  for (const line of lines) expect(line.left).toBeGreaterThanOrEqual(slot.right - 0.5);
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
