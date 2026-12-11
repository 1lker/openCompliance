import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { waitForFiniteAnimations } from "./support/animations";

type EmailDomainsState = components["schemas"]["EmailDomains"];

const operator = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openScopeDrawer(page: Page) {
  await mockSession(page);
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  await page.goto("/?view=program-scope");
  await page.getByRole("button", { name: "Add scope entry" }).click();
  const drawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);
  return drawer;
}

test("a form drawer's footer reads the reason on its own line, then Cancel, then the primary at the end", async ({ page }) => {
  const drawer = await openScopeDrawer(page);
  const reason = drawer.getByRole("status").filter({ hasText: "Choose a scope type." });
  const cancel = drawer.getByRole("button", { name: "Cancel", exact: true });
  const primary = drawer.getByRole("button", { name: "Save scope entry", exact: true });
  await expect(reason).toBeVisible();
  await expect(cancel).toBeVisible();
  await expect(primary).toBeDisabled();
});

test("a form drawer using useServerError hides a server error on edit, keeps it hidden while retrying, and shows a new failure", async ({ page }) => {
  await mockSession(page);
  const empty: EmailDomainsState = {
    access: operator, resolver: "the system resolver", domains: [], schedule: null, running: false, lastRun: null,
  };
  let state = empty;
  let attempts = 0;
  let retryStarted = () => {};
  const retryInFlight = new Promise<void>((resolve) => { retryStarted = resolve; });
  let releaseRetry = () => {};
  const retryHeld = new Promise<void>((resolve) => { releaseRetry = resolve; });

  await page.route(/\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/, async (route) => {
    const request = route.request();
    if (request.method() === "GET") return route.fulfill({ json: state });
    if (request.method() !== "POST") return route.fulfill({ status: 404, json: { error: "not_found" } });
    attempts += 1;
    if (attempts === 1) return route.fulfill({ status: 409, json: { error: "domain_already_listed" } });
    if (attempts === 2) {
      retryStarted();
      await retryHeld;
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    const body = request.postDataJSON() as { name: string; sendsMail: boolean; selectors: string[] };
    state = {
      ...empty,
      domains: [{
        name: body.name, sendsMail: body.sendsMail, selectors: body.selectors,
        dnssec: null, lastCheckedAt: null, addedAt: "2026-12-03T10:00:00Z", results: [],
      }],
    };
    return route.fulfill({ json: state });
  });

  await page.goto("/email-domains");
  await page.getByRole("button", { name: "Add domain", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add domain", exact: true });
  await expect(drawer).toBeVisible();
  const field = drawer.getByRole("textbox", { name: "Domain" });
  const submit = drawer.getByRole("button", { name: "Add domain", exact: true });
  const serverAlert = drawer.locator("form").locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });

  await field.fill("northwind.example");
  await submit.click();
  await expect(serverAlert).toBeVisible();
  await expect(field).toHaveValue("northwind.example");

  await field.fill("mail.northwind.example");
  await expect(serverAlert).toHaveCount(0);

  try {
    await submit.click();
    await retryInFlight;
    await expect(field).toBeDisabled();
    await expect(serverAlert).toHaveCount(0);
  } finally {
    releaseRetry();
  }

  await expect(serverAlert).toBeVisible();
  await expect(field).toHaveValue("mail.northwind.example");

  await field.fill("alerts.northwind.example");
  await expect(serverAlert).toHaveCount(0);
  await submit.click();
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("alerts.northwind.example");
  expect(attempts).toBe(3);
});
