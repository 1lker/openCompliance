import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { InboxItem } from "../src/inbox/transport";
import { notifications } from "./support/toast";

const member = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

function item(id: number, title: string, category: string, readAt: string | null, linkPath = "/my-work"): InboxItem {
  return { id, category, event: "assignment", title, linkPath, createdAt: `2026-12-1${id % 10}T09:00:00Z`, readAt };
}

async function mockInbox(page: Page, items: InboxItem[], options: { older?: InboxItem[] } = {}) {
  const state = { items: [...items], older: [...(options.older ?? [])], reads: [] as unknown[] };
  const unread = () => [...state.items, ...state.older].filter((entry) => entry.readAt === null).length;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: member }));
  await page.route(/\/api\/me\/inbox\/unread(?:\?|$)/, (route) => route.fulfill({ json: { access: member, unread: unread() } }));
  await page.route(/\/api\/me\/inbox\/read(?:\?|$)/, (route) => {
    const body = route.request().postDataJSON() as { ids?: number[]; all?: boolean };
    state.reads.push(body);
    for (const entry of [...state.items, ...state.older]) {
      if (body.all || body.ids?.includes(entry.id)) entry.readAt ??= "2026-12-15T10:00:00Z";
    }
    return route.fulfill({ json: { access: member, unread: unread() } });
  });
  await page.route(/\/api\/me\/inbox(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const page1 = before === null;
    return route.fulfill({
      json: {
        access: member,
        items: page1 ? state.items : state.older,
        unread: unread(),
        nextBefore: page1 && state.older.length > 0 ? state.items.at(-1)!.id : null,
      },
    });
  });
  return state;
}

test("the inbox lists new events first, opens one and marks it read, and the rail counts what is unread", async ({ page }) => {
  const state = await mockInbox(page, [
    item(9, "Evidence request assigned to you: Access review Q4", "assignments", null, "/my-work"),
    item(8, "Approval asked: Change CR-12", "approvals", null),
    item(7, "A check failed: MFA enforced for administrators", "failed_checks", "2026-12-14T08:00:00Z"),
  ], { older: [item(3, "You were given access to the SOC 2 audit", "engagement_access", "2026-12-10T08:00:00Z")] });
  await page.route("**/api/my-work*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/inbox");
  await expect(page.getByRole("heading", { name: "Inbox", exact: true })).toBeVisible();
  const rows = page.getByRole("list", { name: "Inbox" }).getByRole("listitem");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("New");
  await expect(rows.nth(0)).toContainText("Assigned to me");
  await expect(rows.nth(2)).not.toContainText("New");
  await expect(page.getByRole("link", { name: /^Inbox.*2 unread/ }).first()).toBeVisible();

  await page.getByRole("button", { name: "Show older" }).click();
  await expect(rows).toHaveCount(4);
  await expect(rows.nth(3)).toContainText("Audit access");

  await page.getByRole("button", { name: "Mark all as read" }).click();
  await expect(notifications(page)).toContainText("Inbox marked as read");
  expect(state.reads).toContainEqual({ all: true });
  await expect(page.getByRole("button", { name: "Mark all as read" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: /unread/ })).toHaveCount(0);
});

test("opening an unread event marks it read and goes to its record", { tag: "@narrow" }, async ({ page }) => {
  const state = await mockInbox(page, [item(5, "Approval asked: Change CR-12", "approvals", null, "/changes")]);
  await page.route("**/api/**/changes*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/inbox");
  await page.getByRole("link", { name: "Approval asked: Change CR-12" }).click();
  await expect(page).toHaveURL(/\/changes/);
  await expect.poll(() => state.reads).toContainEqual({ ids: [5] });
});

test("an empty inbox says what shows here and links to notification settings", { tag: "@narrow" }, async ({ page }) => {
  await mockInbox(page, []);
  await page.goto("/inbox");
  await expect(page.getByText("Nothing here yet. Events you chose to see in the app will show here.")).toBeVisible();
  await expect(page.getByRole("link", { name: "notification settings" })).toHaveAttribute("href", "/settings/notifications");
});

test("Open takes approval notifications to the record without making a decision", { tag: "@matrix" }, async ({ page }) => {
  const state = await mockInbox(page, [
    { ...item(2, "Check access", "approvals", null, "/changes/2"), event: "approval_requested" },
    { ...item(1, "Review policy", "approvals", null, "/policies/49"), event: "policy_approval_requested" },
  ]);
  await page.route("**/api/changes/2", (route) => route.fulfill({ status: 404, json: {} }));
  const rows = page.getByRole("list", { name: "Inbox" });
  await page.goto("/inbox");
  await expect(rows.getByRole("button", { name: /^Open:/ })).toHaveCount(2);
  await expect(rows.getByRole("button", { name: /^Approve/ })).toHaveCount(0);
  await rows.getByRole("button", { name: "Open: Check access" }).press("Enter");
  await expect(page).toHaveURL(/\/changes\/2$/);
  await expect.poll(() => state.reads).toEqual([{ ids: [2] }]);
});
