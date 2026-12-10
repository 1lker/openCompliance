import { expect, test, type Page } from "@playwright/test";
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

for (const width of [768, 1440]) {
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

test("at 1024 px beside the Settings sidebar, the member table switches to its narrow columns with Actions in view and no scrolling area", async ({ page }) => {
  const width = 1024;
  await openMembers(page, width);
  const table = page.getByRole("table", { name: "Workspace members" });
  const headers = table.getByRole("columnheader");
  await expect(headers).toHaveCount(2);
  await expect(headers.nth(0)).toHaveText("Member");
  await expect(headers.nth(1)).toHaveText("Actions");
  for (const header of await headers.all()) {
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
