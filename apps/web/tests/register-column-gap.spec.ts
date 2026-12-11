import { expect, test, type Locator } from "@playwright/test";
import { activityEvent, activityPath, operator, priya } from "./support/activityMocks";
import { mockOperatorWorkspace } from "./support/headerViews";
import { person } from "./support/people";

// A long name of many short words wraps across the whole Actor column, so its lines end at the column's edge.
const longName = person("member-long-name", "Maria Fernanda de los Santos Oliveira e Albuquerque Nogueira");
const events = [
  activityEvent("50", "control_revised", "2026-12-06T14:00:00Z", longName, {
    controlId: "12",
    controlRevision: 3,
    controlTitle: "Production change approval",
  }),
  activityEvent("49", "signed_in", "2026-12-06T13:00:00Z", priya),
];

type Spacing = { columns: number; closest: number | null; gap: number };

/**
 * The columns the register shows, and the closest any column's text comes to the next column's text in one row.
 * A cell holding only a row checkbox is not text. `gap` is the design's room between columns, in pixels.
 */
function readSpacing(table: Locator): Promise<Spacing> {
  return table.evaluate((element) => {
    const probe = document.createElement("div");
    probe.style.inlineSize = "var(--spacing-8)";
    document.body.append(probe);
    const gap = probe.getBoundingClientRect().width;
    probe.remove();
    const visible = (node: Element) => node.getClientRects().length > 0;
    const textEdges = (cell: Element) => {
      const range = document.createRange();
      let left = Infinity;
      let right = -Infinity;
      const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
      for (let text = walker.nextNode() as Text | null; text; text = walker.nextNode() as Text | null) {
        for (const word of text.data.matchAll(/\S+/g)) {
          range.setStart(text, word.index ?? 0);
          range.setEnd(text, (word.index ?? 0) + word[0].length);
          for (const rect of range.getClientRects()) {
            if (rect.width === 0) continue;
            left = Math.min(left, rect.left);
            right = Math.max(right, rect.right);
          }
        }
      }
      return Number.isFinite(left) ? { left, right } : null;
    };
    const firstRow = element.querySelector(":scope > tbody > tr");
    const columns = firstRow
      ? [...firstRow.children].filter((cell) => visible(cell) && !(cell.querySelector('[role="checkbox"], input[type="checkbox"]') && !textEdges(cell))).length
      : 0;
    let closest: number | null = null;
    for (const row of element.querySelectorAll(":scope > thead > tr, :scope > tbody > tr")) {
      let previous: { left: number; right: number } | null = null;
      for (const cell of [...row.children].filter(visible)) {
        const edges = textEdges(cell);
        if (!edges) continue;
        if (previous) closest = Math.min(closest ?? Infinity, edges.left - previous.right);
        previous = edges;
      }
    }
    return { columns, closest: closest === null ? null : Math.round(closest * 10) / 10, gap };
  });
}

for (const width of [1440, 1280]) {
  test(`at ${width} px an Activity log register keeps the design's room between its columns' text, or stacks`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await mockOperatorWorkspace(page);
    await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));
    await page.goto("/settings/activity");
    const table = page.getByRole("table", { name: /^Activity events/ }).first();
    await expect(table.locator("tbody tr")).toHaveCount(2);

    await expect.poll(async () => {
      const { columns, closest, gap } = await readSpacing(table);
      return columns === 1 || (closest !== null && closest >= gap - 0.5);
    }, { message: "a column's text sits closer to the next column's text than the design's gap" }).toBe(true);
  });
}
