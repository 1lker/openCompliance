import type { Locator, Page } from "@playwright/test";

/** Chromium pages whose text size is already doubled. */
const doubledPages = new WeakSet<Page>();

/**
 * Doubles the browser's text size (WCAG 1.4.4). In Chromium this is the browser's own default font size, as its text
 * size setting changes it, so `rem` and the `40rem` and `64rem` media queries (and `useIsNarrow`) move with the text:
 * at 768 px the page takes its narrow layout. WebKit has no such switch for tests, so there the root font size doubles
 * instead; that doubles `rem` but leaves the media queries at their default-size widths, and is redone on each document.
 */
export async function doubleTextSize(page: Page) {
  if (page.context().browser()?.browserType().name() === "chromium") {
    // The browser's setting stays across navigations: a page that already has it keeps it.
    if (doubledPages.has(page)) return;
    doubledPages.add(page);
    const standard = await page.evaluate(() => Number.parseFloat(getComputedStyle(document.documentElement).fontSize));
    const session = await page.context().newCDPSession(page);
    await session.send("Page.setFontSizes", { fontSizes: { standard: 2 * standard } });
    return;
  }
  await page.addStyleTag({ content: "html { font-size: 200%; }" });
}

/** How far the page's main region, or the document, reaches past the side of the screen. */
export function horizontalOverflow(page: Page): Promise<number> {
  return page.evaluate(() => {
    const main = document.querySelector<HTMLElement>("main, [role='main']");
    const documentOverflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
    return Math.max(documentOverflow, main ? main.scrollWidth - main.clientWidth : 0);
  });
}

/** The statuses in `scope` whose badge cuts off its label. */
export function clippedStatuses(scope: Locator): Promise<string[]> {
  return scope.locator(".oc-status-badge").evaluateAll((badges) => badges
    .filter((badge) => [badge, ...badge.querySelectorAll("*")].some((box) => box.scrollWidth > box.clientWidth + 1))
    .map((badge) => badge.textContent ?? ""));
}

/** The buttons in `scope` whose label is cut off. */
export function clippedButtons(scope: Locator): Promise<string[]> {
  return scope.getByRole("button").evaluateAll((buttons) => buttons
    .filter((button) => (button.textContent ?? "").trim() !== "")
    .filter((button) => [...button.querySelectorAll("*")].some((box) => box.scrollWidth > box.clientWidth + 1))
    .map((button) => button.textContent ?? ""));
}

/** The words (runs of letters or digits) in `scope` that break across two lines. */
export function splitWords(scope: Locator): Promise<string[]> {
  return scope.evaluate((root) => {
    const range = document.createRange();
    const split: string[] = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    // A `display: contents` wrapper (an Astryx Tooltip's) draws no box of its own; its children are measured.
    const hidden = (element: Element | null) => {
      for (let box = element; box && box !== root; box = box.parentElement) {
        if (getComputedStyle(box).display === "contents") continue;
        const rect = box.getBoundingClientRect();
        if (rect.width <= 1 || rect.height <= 1) return true;
      }
      return false;
    };
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (hidden(node.parentElement)) continue;
      for (const word of (node.textContent ?? "").matchAll(/[\p{L}\p{N}]{2,}/gu)) {
        range.setStart(node, word.index);
        range.setEnd(node, word.index + word[0].length);
        const tops = new Set([...range.getClientRects()].filter((rect) => rect.width > 1).map((rect) => Math.round(rect.top)));
        if (tops.size > 1) split.push(word[0]);
      }
    }
    return split;
  });
}

/** The text in `scope` that is cut off: a box that hides part of its text. */
export function clippedText(scope: Locator): Promise<string[]> {
  return scope.evaluate((root) => [...root.querySelectorAll<HTMLElement>("*")]
    .filter((box) => {
      const { overflowX } = getComputedStyle(box);
      return (overflowX === "hidden" || overflowX === "clip") && box.clientWidth > 1 && box.scrollWidth > box.clientWidth + 1;
    })
    .map((box) => box.textContent ?? ""));
}
