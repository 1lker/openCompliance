import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { ASTRYX_CREDIT, OPEN_COMPLIANCE_LICENSE } from "../src/about/credits";
import { scanAccessibility } from "./support/accessibility";

type Notifications = components["schemas"]["Notifications"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openAccountArea(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) return;
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Navigation", exact: true })).toBeVisible();
}

test("every custom property a stylesheet reads is defined, so no declaration is dropped", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/notifications(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, settings: null, channels: [], deliveries: [], nextAfter: null } satisfies Notifications,
  }));
  await page.goto("/?view=notifications");
  await expect(page.getByRole("heading", { name: "Notifications", level: 1 })).toBeVisible();

  const undefinedTokens = await page.evaluate(() => {
    const declared = new Set<string>();
    const read = new Map<string, number>();
    const visit = (rules: CSSRuleList) => {
      for (const rule of Array.from(rules)) {
        if (rule instanceof CSSStyleRule) {
          for (const [, name] of rule.cssText.matchAll(/(--[\w-]+)\s*:/g)) declared.add(name!);
          for (const [, name] of rule.cssText.matchAll(/var\(\s*(--[\w-]+)/g)) read.set(name!, (read.get(name!) ?? 0) + 1);
        } else if (rule instanceof CSSPropertyRule) {
          declared.add(rule.name);
        } else if ("cssRules" in rule) {
          visit((rule as CSSGroupingRule).cssRules);
        }
      }
    };
    for (const sheet of Array.from(document.styleSheets)) visit(sheet.cssRules);
    const root = getComputedStyle(document.documentElement);
    // The tokens a module's CSS reads from the theme and the app: Astryx's own components set their
    // private and optional names (`--_*`, `--astryx-*`, `--table-*`) on their own elements.
    const isThemeToken = (name: string) => /^--(spacing|color|radius|font|text|shadow|oc|auditor)-/.test(name);
    return [...read]
      .filter(([name]) => isThemeToken(name) && !declared.has(name) && root.getPropertyValue(name) === "")
      .map(([name, count]) => `${name} (${count})`)
      .sort();
  });
  expect(undefinedTokens).toEqual([]);
});

test("a toast appears in the app's own viewport, not a fallback one", async ({ page }) => {
  await mockSession(page);
  const delivery: components["schemas"]["Delivery"] = {
    id: 15, event: "test", channel: "email", recipientMemberId: "priya-shah", recipientName: "Priya Shah",
    status: "pending", attempts: 0, failure: null, createdAt: "2026-12-03T09:30:00Z",
    nextAttemptAt: "2026-12-03T09:30:00Z", finishedAt: null,
  };
  const log: Notifications = {
    access: operator,
    settings: { email: true, webhook: false, dueSoonDays: 3, digestHourUtc: 7, maxAttempts: 3, retrySeconds: 300 },
    channels: [
      { channel: "email", health: "connected", lastStatus: "sent", lastFailure: null, lastAttemptAt: "2026-12-03T06:30:01Z" },
      { channel: "webhook", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
    ],
    deliveries: [],
    nextAfter: null,
  };
  await page.route(/\/api\/notifications\/test$/, (route) => route.fulfill({ status: 202, json: { ...log, deliveries: [delivery] } }));
  await page.route(/\/api\/notifications(?:\?|$)/, (route) => route.fulfill({ json: log }));
  await page.goto("/?view=notifications");

  await page.getByRole("button", { name: "Send test" }).click();
  // Astryx also announces the message in a live region, which comes first in the document.
  await expect(page.getByText("Test message queued. Refresh to see its result.").last()).toBeVisible();
  await expect(page.locator("[data-astryx-toast-fallback]")).toHaveCount(0);
});

test.describe("About", () => {
  test.beforeEach(async ({ page }) => {
    await mockSession(page);
    await page.route(/\/api\/notifications(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, settings: null, channels: [], deliveries: [], nextAfter: null } satisfies Notifications,
    }));
    await page.goto("/?view=notifications");
    await expect(page.getByRole("heading", { name: "Notifications", level: 1 })).toBeVisible();
  });

  test("credits Astryx with its link and license from the account area, and returns focus on close", async ({ page }) => {
    await openAccountArea(page);
    const opener = page.getByRole("button", { name: "About", exact: true });
    // WebKit does not focus a button on click, so open it from the keyboard, as its users do.
    await opener.focus();
    await opener.press("Enter");

    const dialog = page.getByRole("dialog", { name: "About Open Compliance" });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("heading", { name: "Interface built with Astryx" })).toBeVisible();
    await expect(dialog.getByRole("link", { name: /^Astryx/ }).first()).toHaveAttribute("href", ASTRYX_CREDIT.homepage);
    for (const name of ASTRYX_CREDIT.packages) await expect(dialog.getByText(name, { exact: true })).toBeVisible();
    await expect(dialog.getByText("MIT", { exact: true })).toBeVisible();
    await expect(dialog.getByRole("link", { name: /Astryx license/ })).toHaveAttribute("href", ASTRYX_CREDIT.licenseText);
    await expect(dialog.getByText(OPEN_COMPLIANCE_LICENSE.license, { exact: true })).toBeVisible();
    await expect(dialog.getByRole("link", { name: /Open Compliance license/ })).toHaveAttribute("href", OPEN_COMPLIANCE_LICENSE.licenseText);

    const layout = await page.evaluate(() => ({
      clientWidth: document.documentElement.clientWidth,
      scrollWidth: document.documentElement.scrollWidth,
    }));
    expect(layout.scrollWidth).toBeLessThanOrEqual(layout.clientWidth);
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(results.violations.map(({ id }) => id)).toEqual([]);

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(opener).toBeFocused();
  });

  test("serves the Astryx license text it links to", async ({ request, baseURL }) => {
    const response = await request.get(new URL(ASTRYX_CREDIT.licenseText, baseURL).toString());
    expect(response.ok()).toBe(true);
    expect(await response.text()).toContain("MIT License");
  });

  test("serves Open Compliance's own license text, the same as the repository's LICENSE", async ({ request, baseURL }) => {
    const response = await request.get(new URL(OPEN_COMPLIANCE_LICENSE.licenseText, baseURL).toString());
    expect(response.ok()).toBe(true);
    expect(await response.text()).toBe(readFileSync(new URL("../../../LICENSE", import.meta.url), "utf8"));
  });
});

test("Open Compliance's license matches the one its manifests declare", () => {
  const web = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { license: string };
  expect(web.license).toBe(OPEN_COMPLIANCE_LICENSE.license);
  const api = readFileSync(new URL("../../api/Cargo.toml", import.meta.url), "utf8");
  expect(api).toContain(`license = "${OPEN_COMPLIANCE_LICENSE.license}"`);
});

test("the credit matches the license and homepage Astryx declares", () => {
  for (const name of ASTRYX_CREDIT.packages) {
    const manifest = JSON.parse(readFileSync(new URL(`../node_modules/${name}/package.json`, import.meta.url), "utf8")) as {
      license: string;
      homepage: string;
    };
    expect(manifest.license).toBe(ASTRYX_CREDIT.license);
    expect(manifest.homepage.replace(/#.*$/, "")).toBe(ASTRYX_CREDIT.homepage);
  }
});
