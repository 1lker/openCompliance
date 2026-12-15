import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { InboxItem } from "../src/inbox/transport";
import { person } from "./support/people";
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

test("keyboard approval targets only the current independent change and marks just that event read", { tag: "@matrix" }, async ({ page }) => {
  const state = await mockInbox(page, [1, 2, 3, 4, 5].map((id) => ({
    ...item(id, `Change ${id}`, "approvals", null, `/changes/${id}`), event: "approval_requested",
  })));
  const createdAt = "2026-12-01T08:00:00Z";
  let approved = false;
  const change = {
    id: "1", title: "Change 1", description: "Rotate staging certificates", category: "cloud-console-and-iam",
    changeType: "normal", state: "awaiting_approval", implementedWithoutApproval: false, requesterMemberId: "other",
    source: "manual", createdAt, updatedAt: createdAt, submittedAt: createdAt,
  };
  const seen = new Set<string>();
  await page.route(/\/api\/changes\/\d+$/, (route) => {
    const id = route.request().url().split("/").at(-1)!;
    seen.add(id);
    return route.fulfill({ json: { access: member, history: [], evidenceDocuments: [], change: {
      ...change, id: id === "2" ? "99" : id,
      submittedAt: id === "3" ? "2026-12-20T00:00:00Z" : id === "5" ? null : createdAt,
      requesterMemberId: id === "4" ? member.memberId : "other",
      state: approved && id === "1" ? "approved" : "awaiting_approval",
    } } });
  });
  await page.route("**/api/changes/1/approve", (route) => {
    approved = true;
    return route.fulfill({ json: { access: member, change: { ...change, state: "approved", approvedAt: "2026-12-19T10:00:00Z" } } });
  });
  await page.goto("/inbox");
  await expect.poll(() => seen.size).toBe(5);
  const approve = page.getByRole("button", { name: "Approve: Change 1" });
  await approve.press("Enter");
  const dialog = page.getByRole("dialog", { name: /Approve change/ });
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(approve).toBeFocused();
  expect(state.reads).toEqual([]);
  await expect(page.getByRole("button", { name: /^Approve:/ })).toHaveCount(1);
  await approve.press("Space");
  await dialog.getByRole("button", { name: "Approve change" }).click();
  await expect.poll(() => state.reads).toEqual([{ ids: [1] }]);
  await expect(approve).toHaveCount(0);
  await page.getByRole("button", { name: "Open: Change 2" }).press("Enter");
  await expect(page).toHaveURL(/\/changes\/2$/);
  await expect.poll(() => state.reads).toEqual([{ ids: [1] }, { ids: [2] }]);
});

test("a policy review keeps the notification unread on failure and retries the same revision", async ({ page }) => {
  const state = await mockInbox(page, [1, 2].map((id) => ({
    ...item(id, `Policy ${id}`, "approvals", null, "/policies/49"), event: "policy_approval_requested",
  })));
  const author = person("dana-okafor", "Dana Okafor");
  const created = { title: "Access policy", createdAt: "2026-12-01T08:00:00Z", createdByMemberId: author.id, createdBy: author };
  const revision = {
    ...created, policyId: "49", revision: 1, content: "Review access annually.", state: "in_review",
    change: null, review: null, publication: null,
    submission: { submittedAt: "2026-12-12T08:00:00Z", submittedByMemberId: author.id, submittedBy: author },
  };
  await page.route("**/api/program/policies/49", (route) => route.fulfill({ json: {
    access: member, currentRevision: revision, lastPublishedRevision: null, inForceRevision: null,
    policy: {
      ...created, id: "49", currentRevision: 1, currentState: "in_review", latestPublishedRevision: null,
      lastPublishedAt: null, ownerMemberId: author.id, owner: author, reviewIntervalMonths: null,
      inForceRevision: null, effectiveFrom: null, nextReviewOn: null, reviewDue: false, retiredAt: null,
    },
  } }));
  const writes: unknown[] = [];
  await page.route("**/api/program/policies/49/revisions/1/review", (route) => {
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 500, json: {} });
    return route.fulfill({ json: { access: member, revision: {
      ...revision, state: "changes_requested", review: {
        decision: "changes_requested", reason: "Clarify scope.", reviewedAt: "2026-12-13T08:00:00Z",
        reviewedByMemberId: member.memberId, reviewedBy: person(member.memberId, "Priya Shah"), singleOperator: false,
      },
    } } });
  });
  await page.goto("/inbox");
  await page.getByRole("button", { name: "Approve: Policy 2" }).press("Enter");
  await page.getByRole("radio", { name: "Request changes" }).click();
  await page.getByLabel("Review reason").fill("Clarify scope.");
  const save = page.getByRole("button", { name: "Record review" });
  await save.click();
  await expect(page.getByText(/Could not record the review/).first()).toBeVisible();
  expect(state.reads).toEqual([]);
  await save.click();
  await expect.poll(() => state.reads).toEqual([{ ids: [2] }]);
  expect(writes).toEqual([writes[0], writes[0]]);
  await expect(page.getByRole("button", { name: /^Approve:/ })).toHaveCount(0);
});
