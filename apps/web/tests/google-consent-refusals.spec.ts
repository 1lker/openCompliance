import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { connector, disconnected, routeInventory, type Connector } from "./support/connectorInventory";
import { googleLatestReply, googleStatusReply } from "./support/google-contract";
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

const operatorAccess: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

async function routeGoogleWorkspace(page: Page, inventoryItem: () => Connector) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/connectors/google-workspace/latest", (route) =>
    route.fulfill({ json: googleLatestReply(null, "not_configured") }),
  );
  await page.route("**/api/connectors/google-workspace/status", (route) =>
    route.fulfill({ json: googleStatusReply() }),
  );
  await routeInventory(page, operatorAccess, () => [inventoryItem()]);
}

async function toastAt(page: Page, path: string): Promise<string> {
  await page.goto(path);
  await expect(page).toHaveURL("/google-workspace");
  await expectOneToastOnly(page);
  const text = (await notifications(page).innerText()).trim();
  await dismissToasts(page);
  return text;
}

test.describe("Google Workspace consent refusal returns", () => {
  test("every mapped refusal shows its own plain-language toast, cleans the URL, and leaves the screen usable", async ({ page }) => {
    await routeGoogleWorkspace(page, () => connector("google_workspace"));

    const unnamed = await toastAt(page, "/google-workspace?consentError=unnamed_reason");
    const reasons = [
      "invalid_google_consent",
      "google_exchange_failed",
      "google_disconnected",
      "google_role_not_allowed",
      "google_session_ended",
      "google_origin_refused",
    ];
    const said = new Set<string>();
    for (const reason of reasons) {
      const text = await toastAt(page, `/google-workspace?consentError=${reason}`);
      expect(text).not.toBe(unnamed);
      expect(text).not.toContain(reason);
      expect(text).not.toMatch(/\b[1-5]\d\d\b/);
      said.add(text);
    }
    expect(said.size).toBe(reasons.length);

    const connect = pageHeader(page).getByRole("button", { name: "Connect Google Workspace", exact: true });
    await expect(connect).toBeVisible();
    await expect(connect).toBeEnabled();
  });

  test("the refusal toast stays visible after the URL is cleaned", async ({ page }) => {
    await page.clock.install();
    await routeGoogleWorkspace(page, () => connector("google_workspace"));

    await page.goto("/google-workspace?consentError=invalid_google_consent");
    await expect(page).toHaveURL("/google-workspace");
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);

    await page.clock.fastForward(500);
    await page.evaluate(
      () => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))),
    );
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
    await expect(pageHeader(page).getByRole("button", { name: "Connect Google Workspace", exact: true })).toBeVisible();
  });

  test("a disconnected-connector refusal renders cleanly alongside the disconnected connector state", async ({ page }) => {
    await routeGoogleWorkspace(page, () => disconnected("google_workspace"));

    const unnamed = await toastAt(page, "/google-workspace?consentError=unnamed_reason");
    await page.goto("/google-workspace?consentError=google_disconnected");
    await expect(page).toHaveURL("/google-workspace");
    await expectOneToastOnly(page);
    const text = (await notifications(page).innerText()).trim();
    expect(text).not.toBe(unnamed);
    expect(text).not.toContain("google_disconnected");
    expect(text).not.toMatch(/\b[1-5]\d\d\b/);

    const openConnectors = page.getByRole("link", { name: "Open Connectors", exact: true });
    await expect(openConnectors).toBeVisible();
    await expect(openConnectors).toHaveAttribute("href", "/connectors");

    const connect = pageHeader(page).getByRole("button", { name: "Connect Google Workspace", exact: true });
    await expect(connect).toBeVisible();
    await expect(connect).toBeDisabled();
  });
});
