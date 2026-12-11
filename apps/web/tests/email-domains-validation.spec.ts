import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type State = components["schemas"]["EmailDomains"];

const apiPath = /\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

const emptyState: State = {
  access: operator,
  resolver: "the system resolver",
  domains: [],
  schedule: null,
  running: false,
  lastRun: null,
};

async function openEmpty(
  page: Page,
  writes: Array<{ method: string; path: string; body: unknown }> = [],
) {
  let state = emptyState;
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(apiPath, async (route) => {
    const request = route.request();
    if (request.method() === "GET") return route.fulfill({ json: state });
    const url = new URL(request.url()).pathname;
    const body = request.postDataJSON() as { name: string; sendsMail: boolean; selectors: string[] };
    writes.push({ method: request.method(), path: url, body });
    state = {
      ...emptyState,
      domains: [{
        name: body.name,
        sendsMail: body.sendsMail,
        selectors: body.selectors,
        dnssec: null,
        lastCheckedAt: null,
        addedAt: "2026-12-11T00:00:00Z",
        results: [],
      }],
    };
    return route.fulfill({ json: state });
  });
  await page.goto("/email-domains");
  await expect(page.getByRole("heading", { name: "Email domains", level: 1 })).toBeVisible();
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

test("Add domain shows no error on open, validates on blur and submit, and preserves domain and selector rules", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  await openEmpty(page, writes);

  await page.getByRole("button", { name: "Add domain", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add domain" });
  const domainField = drawer.getByRole("textbox", { name: "Domain" });
  const selectorsField = drawer.locator("textarea");
  const parkedCheckbox = drawer.getByRole("checkbox", { name: "This domain never sends mail" });
  const submit = drawer.getByRole("button", { name: "Add domain", exact: true });

  // No validation error or disabled-reason message appears before interaction or submit.
  await expect(drawer.getByRole("status").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(drawer.locator('[aria-invalid="true"]')).toHaveCount(0);
  await expect(submit).toBeEnabled();

  // Submitting an empty form reports the error under Domain, focuses it, and sends nothing.
  await submit.click();
  expect(writes).toEqual([]);
  await expect(domainField).toHaveAttribute("aria-invalid", "true");
  await expect(domainField).toBeFocused();

  // Editing clears the stale error; blurring an invalid domain re-validates under the field.
  await domainField.fill("not a domain");
  await expect(domainField).not.toHaveAttribute("aria-invalid", "true");
  await domainField.blur();
  await expect(domainField).toHaveAttribute("aria-invalid", "true");
  await submit.click();
  expect(writes).toEqual([]);
  await expect(domainField).toBeFocused();

  // International names still suggest their punycode xn-- form on blur.
  await domainField.fill("bücher.de");
  await domainField.blur();
  await expect(domainField).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByText("xn--bcher-kva.de", { exact: false }).first()).toBeVisible();
  await domainField.fill("xn--bcher-kva.de");
  await domainField.blur();
  await expect(domainField).not.toHaveAttribute("aria-invalid", "true");

  // Domains exceeding the 246-character _dmarc. ceiling remain refused on submit.
  const longest = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(50), "com"].join(".");
  await domainField.fill(`e.${longest}`);
  await submit.click();
  expect(writes).toEqual([]);
  await expect(domainField).toHaveAttribute("aria-invalid", "true");

  // Invalid selectors validate on blur and submit, and checking never-sends-mail clears and bypasses them.
  await domainField.fill("Northwind.example.");
  await selectorsField.fill("bad selector!");
  await selectorsField.blur();
  await expect(selectorsField).toHaveAttribute("aria-invalid", "true");
  await submit.click();
  expect(writes).toEqual([]);
  await expect(selectorsField).toBeFocused();

  await parkedCheckbox.check();
  await expect(selectorsField).toHaveCount(0);
  await submit.click();
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("northwind.example");
  expect(writes).toEqual([{
    method: "POST",
    path: "/api/email-domains",
    body: { name: "northwind.example", sendsMail: false, selectors: [] },
  }]);
});

test("empty Email domains keeps Add domain and the overflow menu on one header row without horizontal overflow", { tag: "@narrow" }, async ({ page }) => {
  await openEmpty(page);
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const header = pageHeader(page);
  const addButton = header.getByRole("button", { name: "Add domain", exact: true });
  const menuButton = header.getByRole("button", { name: "Email domains actions", exact: true });

  await expect(addButton).toBeVisible();
  await expect(menuButton).toBeVisible();
  await expect(page.getByRole("button", { name: "Add domain", exact: true })).toHaveCount(1);

  const actionsContainer = header.locator(".oc-actions");
  const containerBox = await actionsContainer.boundingBox();
  const addBox = await addButton.boundingBox();
  const menuBox = await menuButton.boundingBox();
  expect(containerBox).not.toBeNull();
  expect(addBox).not.toBeNull();
  expect(menuBox).not.toBeNull();

  // Add domain and the overflow trigger sit on the same row side-by-side.
  expect(Math.abs(addBox!.y - menuBox!.y)).toBeLessThanOrEqual(6);
  expect(addBox!.x + addBox!.width).toBeLessThanOrEqual(menuBox!.x + 1);
  if (viewportWidth < 640) {
    expect(addBox!.width).toBeGreaterThanOrEqual(containerBox!.width - menuBox!.width - 24);
  }

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);

  // Both header controls remain interactive.
  await menuButton.click();
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toBeVisible();
  await page.keyboard.press("Escape");

  await addButton.click();
  await expect(page.getByRole("dialog", { name: "Add domain" })).toBeVisible();
});
