/*
 * Sidebar before|after shots on mocked APIs (not part of the test suite).
 * Start the dev server (`pnpm exec vite --host 127.0.0.1 --port 4173`), then
 * `LABEL=before OUT=/tmp/sidebar pnpm exec playwright test -c design-capture/sidebar.config.ts --trace off`.
 */
import { test } from "@playwright/test";
import type { Page } from "@playwright/test";
import type { Control } from "../src/controls/transport";
import { mockOperatorWorkspace, operator } from "../tests/support/headerViews";
import { person } from "../tests/support/people";
import type { components } from "../src/generated/schema";

/** GDPR active, so the rail shows Privacy. */
const railGdpr: components["schemas"]["PackSummary"] = {
  origin: "shipped", framework: "eu-gdpr", edition: "2016-679", name: "GDPR", requirementCount: 12, mappedRequirementCount: 0,
  active: true, activation: null, recorded: null, readiness: null, licenceNote: "", sourceNote: "",
};
const priya = person("priya-shah", "Priya Shah");
const base: Control = {
  id: "12", title: "Independent approval of production changes",
  objective: "Production changes are approved by someone other than the author.", scope: "Production repositories",
  ownerMemberId: "priya-shah", ownerActive: true, owner: priya, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2026-11-20", reviewIntervalMonths: 12, reviewDueOn: "2026-11-20", reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-02" }, evidenceCadence: "continuous_automated", automatedRule: "github.change-approval@1",
  createdByMemberId: "priya-shah", createdAt: "2026-03-01T09:00:00Z", revision: 2, revisedByMemberId: "priya-shah", revisedBy: priya, revisedAt: "2026-06-01T09:00:00Z",
};
const titles = ["Independent approval of production changes", "Quarterly access review of production systems", "Encryption of customer data at rest",
  "Security awareness training for all staff", "Vendor risk assessment before onboarding", "Incident response plan tested yearly",
  "Backups restored and verified monthly", "MFA enforced on identity provider", "Vulnerability scans on every release", "Logging retained for 12 months"];
const controls = titles.map((title, i) => ({ ...base, id: String(12 + i), title,
  reviewState: i % 3 === 0 ? "overdue" : "upcoming", reviewDueOn: i % 3 === 0 ? "2026-11-20" : "2027-02-01" }));

/** Richer shell than the test default: a named member, the example workspace with roles, GDPR (Privacy), an unread inbox, controls. */
async function mockRichWorkspace(page: Page) {
  await mockOperatorWorkspace(page);
  await page.route("**/api/me/inbox/unread", (r) => r.fulfill({ json: { access: operator, unread: 128 } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (r) => r.fulfill({ json: { access: operator, packs: [railGdpr], nextBefore: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (r) => r.fulfill({ json: { access: operator, controls, nextBefore: null } }));
  await page.route("**/api/example/roster", (r) => r.fulfill({ json: { readOnly: false, workspaceId: operator.workspaceId,
    members: [{ memberId: operator.memberId, displayName: "Priya Shah", role: "operator" }] } }));
}

const label = process.env.LABEL ?? "after";
const out = process.env.OUT ?? "/tmp/sidebar";
const pages = [
  ["home", "/"],
  ["controls", "/controls"],
  ["my-work", "/my-work"],
] as const;
const widths = [
  [1728, 1080, 2],
  [360, 780, 2],
] as const;

for (const [name, path] of pages) {
  for (const [w, h, dpr] of widths) {
    test(`${name} ${w}`, async ({ browser }) => {
      const context = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: dpr });
      const page = await context.newPage();
      await mockRichWorkspace(page);
      await page.goto(path);
      await page.waitForTimeout(1500);
      await page.screenshot({ path: `${out}/${label}-${name}-${w}.png` });
      if (w === 360 && name === "home") {
        const more = page.getByRole("navigation", { name: "Primary navigation", exact: true }).getByRole("button", { name: "More", exact: true });
        if (await more.isVisible().catch(() => false)) {
          await more.click();
          await page.waitForTimeout(700);
          await page.screenshot({ path: `${out}/${label}-drawer-${w}.png` });
        }
      }
      await context.close();
    });
  }
}

test("collapsed controls 1728", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1728, height: 1080 }, deviceScaleFactor: 2 });
  const page = await context.newPage();
  await page.addInitScript(() => window.localStorage.setItem("open-compliance.rail-collapsed", "true"));
  await mockRichWorkspace(page);
  await page.goto("/controls");
  await page.waitForTimeout(1500);
  await page.screenshot({ path: `${out}/${label}-collapsed-controls-1728.png` });
  await context.close();
});

test("drawer 768", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 768, height: 1024 }, deviceScaleFactor: 2 });
  const page = await context.newPage();
  await mockRichWorkspace(page);
  await page.goto("/controls");
  await page.waitForTimeout(1500);
  await page.getByRole("button", { name: /open navigation/i }).first().click().catch(() => undefined);
  await page.waitForTimeout(700);
  await page.screenshot({ path: `${out}/${label}-drawer-768.png` });
  await context.close();
});

test("collapsed flyout 1728", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1728, height: 1080 }, deviceScaleFactor: 2 });
  const page = await context.newPage();
  await page.addInitScript(() => window.localStorage.setItem("open-compliance.rail-collapsed", "true"));
  await mockRichWorkspace(page);
  await page.goto("/controls");
  await page.waitForTimeout(1200);
  await page.getByRole("navigation", { name: "Workspace navigation" }).getByRole("button", { name: "Program", exact: true }).click();
  await page.waitForTimeout(600);
  await page.screenshot({ path: `${out}/${label}-collapsed-flyout-1728.png` });
  await context.close();
});
