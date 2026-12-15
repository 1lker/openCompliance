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
  await page.route(/\/api\/me\/inbox\/unread(?:\?|$)/, (route) => route.fulfill({ json: { access, unread: 0 } }));
}

async function choose(page: Page, label: string, option: string) {
  await page.getByRole("combobox", { name: label }).click();
  await page.getByRole("option", { name: option, exact: true }).click();
}

test("a reviewer changes email and inbox per event and keeps them with Save changes", { tag: "@narrow" }, async ({ page }) => {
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
    await expect(page.getByRole("combobox", { name: `${label}: email` })).toBeVisible();
    await expect(page.getByRole("switch", { name: `${label}: in the app` })).toBeChecked();
  }
  for (const label of ["Failed checks", "Approvals", "Assigned to me", "Connector health"]) {
    await expect(page.getByRole("combobox", { name: `${label}: email` })).toHaveCount(0);
  }
  const save = page.getByRole("button", { name: "Save changes" });
  await expect(save).toBeDisabled();

  await choose(page, "Auditor follow-ups: email", "No email");
  await page.getByRole("switch", { name: "Audit access: in the app", exact: true }).click();
  await expect(page.getByText("Unsaved changes")).toBeVisible();
  expect(mock.saved).toHaveLength(0);

  await save.click();
  await expect(notifications(page)).toContainText("Notification choices saved");
  await expect(save).toBeDisabled();
  expect(mock.saved).toHaveLength(1);
  expect(mock.saved[0]!.body).toMatchObject({
    categories: expect.arrayContaining([
      { category: "auditor_follow_ups", choice: "off", inApp: true },
      { category: "engagement_access", choice: "immediate", inApp: false },
    ]),
    digest: "daily",
  });

  await page.reload();
  await expect(page.getByRole("combobox", { name: "Auditor follow-ups: email" })).toContainText("No email");
  await expect(page.getByRole("switch", { name: "Audit access: in the app", exact: true })).not.toBeChecked();
  await expect(page.getByRole("heading", { name: "Defaults for members", exact: true })).toHaveCount(0);
  expect(adminReads).toEqual([]);
});

test("leaving with unsaved choices asks first, and Discard puts them back", { tag: "@narrow" }, async ({ page }) => {
  await signedInAs(page, reviewer);
  const mock = await mockNotificationChoices(page, () => reviewer);
  await page.goto("/notifications");
  await choose(page, "Reminders: email", "Email in the digest");

  await page.getByRole("button", { name: "Discard", exact: true }).click();
  await expect(page.getByRole("combobox", { name: "Reminders: email" })).toContainText("Email as it happens");
  await expect(page.getByRole("button", { name: "Save changes" })).toBeDisabled();

  await choose(page, "Reminders: email", "No email");
  await page.getByRole("button", { name: "Close settings" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Keep editing" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Reminders: email" })).toContainText("No email");

  await page.getByRole("button", { name: "Close settings" }).click();
  await dialog.getByRole("button", { name: "Discard changes" }).click();
  await expect(page.getByRole("combobox", { name: "Reminders: email" })).toHaveCount(0);
  expect(mock.saved).toHaveLength(0);
});

test("a member's digest set to off says what that means for updates", { tag: "@narrow" }, async ({ page }) => {
  await signedInAs(page, reviewer);
  const mock = await mockNotificationChoices(page, () => reviewer);
  await page.goto("/notifications");
  await choose(page, "Digest email: how often", "Off");
  await expect(page.getByText("No digest. Updates set to Email in the digest are not sent.")).toBeVisible();
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(notifications(page)).toContainText("Notification choices saved");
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
  await expect(page.getByRole("combobox", { name: "Failed checks: email" })).toContainText("Email in the digest");

  await choose(page, "Failed checks: default email for members", "Email as it happens");
  await page.getByRole("switch", { name: "Connector health: in the app by default", exact: true }).click();
  await page.getByRole("button", { name: "Save changes" }).last().click();
  await expect(notifications(page)).toContainText("Defaults saved");
  await expect(page.getByRole("combobox", { name: "Failed checks: email" })).toContainText("Email as it happens");
  await expect(page.getByRole("switch", { name: "Connector health: in the app", exact: true })).not.toBeChecked();
  expect(mock.saved.at(-1)).toMatchObject({
    path: "/api/notifications/defaults",
    body: {
      categories: expect.arrayContaining([
        { category: "failed_checks", choice: "immediate", inApp: true },
        { category: "connector_health", choice: "immediate", inApp: false },
      ]),
    },
  });
});
