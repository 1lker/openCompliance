import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { selectElementText } from "./support/selection";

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
const duplicateOne: Row = {
  ...owner, memberId: "mem_sam_alpha", displayName: "Sam Patel", contactEmail: "sam.patel@example.test",
  role: "reviewer", lastSignedInAt: "2026-12-01T11:00:00Z",
};
const duplicateTwo: Row = {
  ...owner, memberId: "mem_sam_compliance_ops", displayName: "Sam Patel",
  contactEmail: "sam.patel.compliance.operations@example.test", role: "tester", lastSignedInAt: null,
};

async function routeMembers(page: Page, members: Row[]) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, signInMethod: "accessCode", members, nextAfter: null },
  }));
  await page.goto("/?view=members");
  await expect(page.getByRole("table", { name: "Workspace members" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Actions for Olivia Operator" })).toBeVisible();
}

async function openMembers(page: Page, width: number) {
  await page.setViewportSize({ width, height: 900 });
  await routeMembers(page, [owner, reviewer, tester, former, otherFormer]);
}

for (const width of [1024, 1440]) {
  test(`at ${width} px the member table shows every column, Actions included, with no scrolling area`, async ({ page }) => {
    await openMembers(page, width);
    const table = page.getByRole("table", { name: "Workspace members" });
    await expect(table.getByRole("columnheader")).toHaveCount(4);
    for (const header of await table.getByRole("columnheader").all()) {
      const box = (await header.boundingBox())!;
      expect(box.x + box.width).toBeLessThanOrEqual(width);
    }
    await expect(table.getByRole("row").filter({ hasText: "Olivia Operator" })).toContainText("2 Dec 2026, 09:15 UTC");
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

test("in the Settings pane a member's last sign-in stays on one line under the status", async ({ page }) => {
  await openMembers(page, 1440);
  const row = page.getByRole("table", { name: "Workspace members" }).getByRole("row").filter({ hasText: "Olivia Operator" });
  const lastSignIn = row.getByText(/^Last sign-in /);
  await expect(lastSignIn).toBeVisible();
  const lines = await lastSignIn.evaluate((element) =>
    Math.round(element.getBoundingClientRect().height / parseFloat(getComputedStyle(element).lineHeight)));
  expect(lines).toBe(1);
});

test("at 768 px beside the Settings list, the member table switches to its narrow columns without remounting, preserving focus and an open row menu", async ({ page }) => {
  await openMembers(page, 1280);
  const settingsNav = page.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(settingsNav).toBeVisible();

  const table = page.getByRole("table", { name: "Workspace members" });
  const headers = table.getByRole("columnheader");
  await expect(headers).toHaveCount(4);

  const marcusButton = page.getByRole("button", { name: "Actions for Marcus Lee" });
  const origTable = await table.elementHandle();
  const origButton = await marcusButton.elementHandle();
  expect(origTable).not.toBeNull();
  expect(origButton).not.toBeNull();

  try {
    // Open a row MoreMenu at 1280 px, then shrink to 768 px where the pane crosses < 640 px beside the Settings list.
    await marcusButton.click();
    await expect(marcusButton).toHaveAttribute("aria-expanded", "true");
    const changeRoleItem = page.getByRole("menuitem", { name: "Change role", exact: true });
    await expect(changeRoleItem).toBeVisible();

    const width = 768;
    await page.setViewportSize({ width, height: 900 });
    await expect(settingsNav).toBeVisible();
    await expect(headers).toHaveCount(2);
    await expect(headers.nth(0)).toHaveText("Member");
    await expect(headers.nth(1)).toHaveText("Actions");
    for (const header of await headers.all()) {
      const box = (await header.boundingBox())!;
      expect(box.x + box.width).toBeLessThanOrEqual(width);
    }
    await expect(page.getByRole("button", { name: "Actions for Olivia Operator" })).toBeInViewport({ ratio: 1 });
    await expect(marcusButton).toBeInViewport({ ratio: 1 });
    const scrolling = await table.evaluate((element) => {
      const found: string[] = [];
      for (let node: Element | null = element; node && node !== document.body; node = node.parentElement) {
        if (node.scrollWidth > node.clientWidth && getComputedStyle(node).overflowX !== "visible") found.push(node.tagName);
      }
      return found;
    });
    expect(scrolling).toEqual([]);

    // Neither the table nor the row action button remounted, and the open row menu survived the narrow switch.
    expect(await table.evaluate((node, orig) => node === orig, origTable)).toBe(true);
    expect(await marcusButton.evaluate((node, orig) => node === orig, origButton)).toBe(true);
    await expect(marcusButton).toHaveAttribute("aria-expanded", "true");
    await expect(changeRoleItem).toBeVisible();

    // Closing the menu returns focus to the row button; focus survives growing to 1280 px and shrinking back to 768 px.
    await page.keyboard.press("Escape");
    await expect(changeRoleItem).toHaveCount(0);
    await expect(marcusButton).toBeFocused();

    await page.setViewportSize({ width: 1280, height: 900 });
    await expect(headers).toHaveCount(4);
    expect(await table.evaluate((node, orig) => node === orig, origTable)).toBe(true);
    expect(await marcusButton.evaluate((node, orig) => node === orig, origButton)).toBe(true);
    await expect(marcusButton).toBeFocused();

    await page.setViewportSize({ width: 768, height: 900 });
    await expect(headers).toHaveCount(2);
    expect(await table.evaluate((node, orig) => node === orig, origTable)).toBe(true);
    expect(await marcusButton.evaluate((node, orig) => node === orig, origButton)).toBe(true);
    await expect(marcusButton).toBeFocused();
  } finally {
    await origTable?.dispose();
    await origButton?.dispose();
  }
});

test(
  "selecting a member supporting line, cell or row never includes a hidden separator, including wrapped duplicate-name rows",
  { tag: ["@narrow", "@tablet", "@webkit"] },
  async ({ page }) => {
    await routeMembers(page, [owner, reviewer, duplicateOne, duplicateTwo]);
    const table = page.getByRole("table", { name: "Workspace members" });
    const width = page.viewportSize()!.width;
    // Stacked (a box under 640 px, such as the Settings pane at tablet width), the register has no Status column and
    // its first cell also holds the status sentence.
    const showsColumns = await table.getByRole("columnheader", { name: "Status", exact: true }).isVisible();

    // Single-fact supporting line: Olivia Operator (olivia@example.test).
    const oliviaRow = table.getByRole("row").filter({ hasText: "Olivia Operator" });
    // Olivia is the signed-in member: You follows her name on its own line, and the address line is the one under it.
    const oliviaLine = oliviaRow.locator(".oc-facts-line", { hasText: "olivia@example.test" });
    const oliviaFact = oliviaLine.locator(".oc-fact");
    await expect(oliviaFact).toHaveCount(1);
    expect((await oliviaFact.textContent())?.trim()).toBe("olivia@example.test");
    expect((await selectElementText(oliviaLine)).trim()).toBe("olivia@example.test");
    expect(await oliviaLine.ariaSnapshot()).not.toContain("·");

    // Non-self member: Marcus Lee (marcus@example.test) — supporting line, full cell and full row.
    const marcusRow = table.getByRole("row").filter({ hasText: "Marcus Lee" });
    const marcusCell = marcusRow.getByRole("cell").first();
    const marcusLine = marcusRow.locator(".oc-facts-line");
    expect((await selectElementText(marcusLine)).trim()).toBe("marcus@example.test");
    expect(await marcusLine.ariaSnapshot()).not.toContain("·");
    if (showsColumns) {
      const cellSelection = await selectElementText(marcusCell);
      expect(cellSelection).toContain("Marcus Lee");
      expect(cellSelection).toContain("marcus@example.test");
      expect(cellSelection).not.toContain("·");

      const rowSelection = await selectElementText(marcusRow);
      expect(rowSelection).toContain("marcus@example.test");
      expect(rowSelection).not.toContain("·");
    }

    // Duplicate-name member whose email and ID share a supporting line (and stack on two lines when narrow).
    const samRow = table.getByRole("row").filter({ hasText: duplicateTwo.memberId });
    const samCell = samRow.getByRole("cell").first();
    const samLine = samRow.locator(".oc-facts-line");
    const samFacts = samLine.locator(".oc-fact");
    await expect(samFacts).toHaveCount(2);
    expect((await samFacts.nth(0).textContent())?.trim()).toBe(duplicateTwo.contactEmail);
    expect((await samFacts.nth(1).textContent())?.trim()).toBe(duplicateTwo.memberId);

    const samSelection = await selectElementText(samLine);
    expect(samSelection).toContain(duplicateTwo.contactEmail!);
    expect(samSelection).toContain(duplicateTwo.memberId);
    expect(samSelection).not.toContain("·");
    expect(await samLine.ariaSnapshot()).not.toContain("·");

    if (width < 1024) {
      const emailBox = (await samFacts.nth(0).boundingBox())!;
      const idBox = (await samFacts.nth(1).boundingBox())!;
      expect(idBox.y).toBeGreaterThan(emailBox.y);
    }
    if (showsColumns) {
      const samCellSelection = await selectElementText(samCell);
      expect(samCellSelection).toContain(duplicateTwo.contactEmail!);
      expect(samCellSelection).toContain(duplicateTwo.memberId);
      expect(samCellSelection).not.toContain("·");
    }
  },
);
