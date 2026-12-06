import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { expectNotSetUp } from "./support/notSetUp";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

async function mockSetupCheckWithUnsignedHandoff(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      checkedAt: "2026-12-03T09:30:00Z",
      ready: true,
      probes: [
        { id: "oidc_discovery", status: "ok", code: "issuer_discovered" },
        { id: "active_operator", status: "ok", code: "operator_present" },
      ],
      nextStep: "open_evidence",
    },
  }));
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, configured: false, keys: [], nextAfter: null },
  }));
}

test("Setup check never links back to itself from a not-set-up capability", async ({ page }) => {
  await mockSetupCheckWithUnsignedHandoff(page);

  await page.goto("/setup-check");
  await expect(page.getByRole("heading", { name: "Setup check", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);

  const signing = page.getByRole("region", { name: "Audit handoff signing" });
  const group = signing.getByRole("group", { name: "Audit handoff signing" });
  await expectNotSetUp(group, { isOperator: true, onSetupCheck: true });
  await expect(group.locator('a[href="/setup-check"]')).toHaveCount(0);
  await expect(group.getByRole("link", { name: /Setup check/i })).toHaveCount(0);
});
