import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Row = components["schemas"]["MemberRow"];

const operator = { workspaceId: "members-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const owner: Row = {
  memberId: "owner", displayName: "Olivia Operator", contactEmail: "olivia@example.test", role: "operator",
  deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: "2026-12-02T09:15:00Z",
  exampleRoster: false,
};
const reviewer: Row = {
  ...owner, memberId: "marcus", displayName: "Marcus Lee", contactEmail: "marcus@example.test", role: "reviewer",
  lastSignedInAt: "2026-12-01T14:05:00Z",
};
const tester: Row = {
  ...owner, memberId: "tess", displayName: "Tess Tester", contactEmail: null, role: "tester", lastSignedInAt: null,
};
const former: Row = {
  ...owner, memberId: "rex", displayName: "Rex Reviewer", contactEmail: null, role: null,
  deactivatedAt: "2026-12-03T09:30:00Z", lastSignedInAt: "2026-11-30T10:00:00Z",
};
const otherFormer: Row = {
  ...former, memberId: "nina", displayName: "Nina Okafor", deactivatedAt: "2026-11-27T16:45:00Z",
  lastSignedInAt: "2026-11-26T08:20:00Z",
};

async function openMembers(page: Page, width: number) {
  await page.setViewportSize({ width, height: 900 });
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, signInMethod: "accessCode", members: [owner, reviewer, tester, former, otherFormer], nextAfter: null },
  }));
  await page.goto("/?view=members");
  await expect(page.getByRole("table", { name: "Workspace members" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Actions for Olivia Operator" })).toBeVisible();
}

/** The text of an element as it is laid out: one string per rendered line, in reading order. */
async function renderedLines(element: Locator) {
  return element.evaluate((root) => {
    type Piece = { centre: number; left: number; character: string };
    const pieces: Piece[] = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.textContent ?? "";
      for (let index = 0; index < text.length; index += 1) {
        range.setStart(node, index);
        range.setEnd(node, index + 1);
        const rect = range.getClientRects()[0];
        if (rect && rect.width > 0) pieces.push({ centre: rect.top + rect.height / 2, left: rect.left, character: text.charAt(index) });
      }
    }
    pieces.sort((a, b) => a.centre - b.centre);
    const lines: Array<{ centre: number; pieces: Piece[] }> = [];
    for (const piece of pieces) {
      const line = lines.at(-1);
      if (line && Math.abs(piece.centre - line.centre) <= 6) line.pieces.push(piece);
      else lines.push({ centre: piece.centre, pieces: [piece] });
    }
    return lines.map((line) => line.pieces.sort((a, b) => a.left - b.left).map((piece) => piece.character).join("")
      .replaceAll(" ", " ").trim());
  });
}

for (const width of [768, 1024, 1440]) {
  test(`at ${width} px the member table shows every column, Last sign-in and Actions included, with no scrolling area`, async ({ page }) => {
    await openMembers(page, width);
    const table = page.getByRole("table", { name: "Workspace members" });
    await expect(table.getByRole("columnheader")).toHaveCount(6);
    for (const header of await table.getByRole("columnheader").all()) {
      const box = (await header.boundingBox())!;
      expect(box.x + box.width).toBeLessThanOrEqual(width);
    }
    await expect(page.getByRole("button", { name: "Actions for Olivia Operator" })).toBeInViewport({ ratio: 1 });
    await expect(page.getByRole("button", { name: "Actions for Marcus Lee" })).toBeInViewport({ ratio: 1 });
    const scrolling = await table.evaluate((element) => {
      const found: string[] = [];
      for (let node: Element | null = element; node && node !== document.body; node = node.parentElement) {
        if (node.scrollWidth > node.clientWidth && getComputedStyle(node).overflowX !== "visible") found.push(node.tagName);
      }
      return found;
    });
    expect(scrolling).toEqual([]);
  });
}

test("a line of a member's entry never ends or begins with the separator, and never holds the zone alone", async ({ page }) => {
  await openMembers(page, page.viewportSize()!.width);
  const rows = page.getByRole("table", { name: "Workspace members" }).getByRole("row");
  for (const name of ["Olivia Operator", "Marcus Lee", "Tess Tester", "Rex Reviewer", "Nina Okafor"]) {
    for (const cell of await rows.filter({ hasText: name }).getByRole("cell").all()) {
      for (const line of await renderedLines(cell)) {
        expect(line, `in ${name}'s row`).not.toMatch(/^·|·$/);
        expect(line, `in ${name}'s row`).not.toBe("UTC");
      }
    }
  }
});

test("a narrow entry says the status and the last sign-in in one sentence, not in two blocks", async ({ page }) => {
  const width = page.viewportSize()!.width;
  test.skip(width >= 768, "Wide screens show a column for each");
  await openMembers(page, width);
  const row = page.getByRole("table", { name: "Workspace members" }).getByRole("row").filter({ hasText: "Olivia Operator" });
  const lines = await renderedLines(row.getByRole("cell").first());
  const status = lines.find((line) => line.includes("Active"));
  expect(status).toContain("Last sign-in");
  expect(lines.filter((line) => line.startsWith("Last sign-in"))).toEqual([]);
});

test("a value that is not there reads in the body size, with the other values of its column", async ({ page }) => {
  const width = page.viewportSize()!.width;
  test.skip(width < 768, "Narrow screens have no Sign-in or Last sign-in column");
  await openMembers(page, width);
  const table = page.getByRole("table", { name: "Workspace members" });
  const fontSize = (element: Locator) => element.evaluate((node) => getComputedStyle(node).fontSize);
  const code = await fontSize(table.getByText("Sign-in code", { exact: true }).first());
  expect(await fontSize(table.getByText("Not available", { exact: true }).first())).toBe(code);
  const date = await fontSize(table.locator('time[datetime="2026-12-02T09:15:00Z"]'));
  expect(await fontSize(table.getByText("Not yet", { exact: true }))).toBe(date);
});
