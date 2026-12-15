import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { mockNotificationChoices } from "./support/notificationChoices";
import { notifications } from "./support/toast";

const reviewer = { workspaceId: "northwind", memberId: "ines-garcia", role: "reviewer" } satisfies WorkspaceAccess;
// No presets: a full operator, as the delivery log specs sign in.
const administrator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function choose(page: Page, label: string, option: string) {
  await page.getByRole("combobox", { name: label }).click();
  await page.getByRole("option", { name: option, exact: true }).click();
}

test("a reviewer turns off auditor follow-ups and sees only the events their role receives", { tag: "@narrow" }, async ({ page }) => {
  await signedInAs(page, reviewer);
  const mock = await mockNotificationChoices(page, () => reviewer);
  const adminReads: string[] = [];
  await page.route(/\/api\/notifications(?:\/defaults)?(?:\?|$)/, (route) => {
    adminReads.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });

  await page.goto("/notifications");
  await expect(page.getByRole("heading", { name: "Your notifications", exact: true })).toBeVisible();
  for (const label of ["Reminders", "Auditor follow-ups", "Audit access"]) {
    await expect(page.getByRole("combobox", { name: `${label}: how it reaches you` })).toBeVisible();
  }
  for (const label of ["Failed checks", "Approvals", "Assigned to me", "Connector health"]) {
    await expect(page.getByRole("combobox", { name: `${label}: how it reaches you` })).toHaveCount(0);
  }

  await choose(page, "Auditor follow-ups: how it reaches you", "Off");
  await expect(notifications(page)).toContainText("Notification choice saved");
  await expect(page.getByRole("combobox", { name: "Auditor follow-ups: how it reaches you" })).toContainText("Off");
  expect(mock.saved).toHaveLength(1);
  expect(mock.saved[0]!.body).toMatchObject({
    categories: expect.arrayContaining([{ category: "auditor_follow_ups", choice: "off" }]),
    digest: "daily",
  });

  await page.reload();
  await expect(page.getByRole("combobox", { name: "Auditor follow-ups: how it reaches you" })).toContainText("Off");
  await expect(page.getByRole("heading", { name: "Defaults for members", exact: true })).toHaveCount(0);
  expect(adminReads).toEqual([]);
});

test("a member's digest set to off says what that means for updates", { tag: "@narrow" }, async ({ page }) => {
  await signedInAs(page, reviewer);
  const mock = await mockNotificationChoices(page, () => reviewer);
  await page.goto("/notifications");
  await choose(page, "Digest email: how often", "Off");
  await expect(page.getByText("No digest. Updates set to In the digest are not sent.")).toBeVisible();
  expect(mock.saved.at(-1)!.body).toMatchObject({ digest: "off" });
});

test("an administrator sets a workspace default and their own choice follows it", { tag: "@narrow" }, async ({ page }) => {
  await signedInAs(page, administrator);
  const mock = await mockNotificationChoices(page, () => administrator);
  await page.route(/\/api\/notifications(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: administrator,
      settings: { email: true, webhook: false, dueSoonDays: 7, digestHourUtc: 8, maxAttempts: 3, retrySeconds: 300 },
      channels: [
        { channel: "email", health: "connected", lastStatus: "sent", lastFailure: null, lastAttemptAt: "2026-12-09T08:00:00Z" },
        { channel: "webhook", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
      ],
      deliveries: [],
      nextAfter: null,
    },
  }));

  await page.goto("/notifications");
  await expect(page.getByRole("heading", { name: "Your notifications", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Defaults for members", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Failed checks: how it reaches you" })).toContainText("In the digest");

  await choose(page, "Failed checks: default for members", "As it happens");
  await expect(notifications(page)).toContainText("Default saved");
  await expect(page.getByRole("combobox", { name: "Failed checks: how it reaches you" })).toContainText("As it happens");
  expect(mock.saved.at(-1)).toMatchObject({
    path: "/api/notifications/defaults",
    body: { categories: expect.arrayContaining([{ category: "failed_checks", choice: "immediate" }]) },
  });
});
