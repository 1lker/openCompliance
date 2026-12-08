import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Row = components["schemas"]["MemberRow"];

/** A time reads to the minute in UTC: no seconds, no fraction, and the zone said once. */
const TO_THE_MINUTE_UTC = /^\d{1,2} [A-Z][a-z]{2} \d{4}, \d{2}:\d{2} UTC$/;
const operator = { workspaceId: "members-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const owner: Row = {
  memberId: "owner", displayName: "Olivia Operator", contactEmail: "olivia@example.test", role: "operator",
  deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: "2026-12-02T09:15:00Z",
  exampleRoster: false,
};
const former: Row = {
  ...owner, memberId: "rex", displayName: "Rex Reviewer", contactEmail: null, role: null,
  deactivatedAt: "2026-12-03T09:30:00Z", lastSignedInAt: "2026-11-30T10:00:00Z",
};

async function openMembers(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/members(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, signInMethod: "accessCode", members: [owner, former], nextAfter: null } }));
  await page.goto("/?view=members");
  await expect(page.getByRole("table", { name: "Workspace members" })).toBeVisible();
}

/** The part of the element that a clipping ancestor, up to the table's frame, hides: how far past its own box the text reaches. */
async function hiddenWidth(time: Locator) {
  return time.evaluate((element) => {
    const text = element.getBoundingClientRect();
    let clip = Infinity;
    for (let parent = element.parentElement; parent && !parent.classList.contains("members-table-frame"); parent = parent.parentElement) {
      if (getComputedStyle(parent).overflowX !== "visible") clip = Math.min(clip, parent.getBoundingClientRect().right);
      const cell = parent.closest("td");
      if (cell === parent) clip = Math.min(clip, cell.getBoundingClientRect().right - parseFloat(getComputedStyle(cell).paddingRight));
    }
    return Math.max(0, text.right - clip);
  });
}

test("the Status column shows the whole end time, wrapping rather than cutting it", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  await openMembers(page);
  const row = page.getByRole("row", { name: /Rex Reviewer/ });
  const time = row.locator('time[datetime="2026-12-03T09:30:00Z"]').first();
  await expect(time).toBeVisible();
  // The whole value is in the page and none of it reaches past the cell that holds it.
  await expect(time).toHaveText(TO_THE_MINUTE_UTC);
  await expect(time).toContainText("3 Dec 2026, 09:30");
  expect(await hiddenWidth(time)).toBe(0);
  // Nothing in the row is clipped by its own box either.
  const clipped = await row.evaluate((element) =>
    [...element.querySelectorAll("td, th")].filter((cell) => cell.scrollWidth > cell.clientWidth).length);
  expect(clipped).toBe(0);
});
