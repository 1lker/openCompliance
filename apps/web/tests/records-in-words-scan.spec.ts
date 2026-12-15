import { expect, test, type Page } from "@playwright/test";
import { roleViewKeys, startHref, views, type ViewKey } from "../src/workspace-nav";
import { trackInFlightReads, violationsOnPage } from "./support/recordsInWords";

const project = process.env.OPEN_COMPLIANCE_EXAMPLE_TEST_PROJECT;
const origin = process.env.OPEN_COMPLIANCE_BASE_URL;
const roles = ["Operator", "Reviewer", "Tester", "Participant"] as const;
const roleKeys = { Operator: "operator", Reviewer: "reviewer", Tester: "tester", Participant: "participant" } as const;
/** Rows opened per register; the example holds a handful of records, so this reaches every one. */
const RECORDS_PER_VIEW = 6;

test.use({ trace: "off", screenshot: "off", video: "off" });

/**
 * Tables whose rows hold actions that open a drawer, not records. A drawer left open blocks the next click, and the
 * records of the screen are in the table after it.
 */
const ACTION_TABLES: readonly string[] = ["Required by the active frameworks"];

/** The position of the table a screen lists its records in: the first that is not a table of row actions. */
async function registerPosition(page: Page): Promise<number> {
  const names = await page.getByRole("table").evaluateAll((tables) => tables.map((table) => table.getAttribute("aria-label")));
  return Math.max(names.findIndex((name) => !ACTION_TABLES.includes(name ?? "")), 0);
}

/** Opens each of the first records of a register, then each of its tabs and evidence items. */
async function scanRecords(page: Page, where: string): Promise<string[]> {
  const rows = page.getByRole("table").nth(await registerPosition(page)).getByRole("row");
  const count = Math.min(await rows.count().catch(() => 0), RECORDS_PER_VIEW + 1);
  const found: string[] = [];
  for (let index = 1; index < count; index += 1) {
    const opener = rows.nth(index).locator("a, button").first();
    if (!(await opener.isVisible().catch(() => false))) continue;
    await opener.click();
    found.push(...await violationsOnPage(page, `${where} › record ${index}`));
    const tabs = page.getByRole("tab");
    for (let tab = 0; tab < await tabs.count(); tab += 1) {
      const name = (await tabs.nth(tab).innerText()).trim();
      await tabs.nth(tab).click();
      found.push(...await violationsOnPage(page, `${where} › record ${index} › ${name}`));
    }
    // A control keeps its manual evidence and Prowler scanner results behind a button each.
    for (const panel of [/^View manual evidence$/, /^View Prowler scanner results$/]) {
      const opener = page.getByRole("button", { name: panel });
      if (!(await opener.isVisible().catch(() => false))) continue;
      await opener.click();
      found.push(...await violationsOnPage(page, `${where} › record ${index} › ${panel.source}`));
    }
    const items = page.locator(".engagements-selection-button");
    for (let item = 0; item < await items.count(); item += 1) {
      await items.nth(item).click();
      found.push(...await violationsOnPage(page, `${where} › record ${index} › evidence ${item + 1}`));
    }
  }
  return found;
}

test.describe("the approval example", () => {
  test.skip(!project || !origin, "Run the isolated approval example to exercise this spec.");
  test.setTimeout(300_000);
  for (const role of roles) {
    test(`${role}: no screen prints a long digest, a time with seconds or an ISO date`, async ({ page }) => {
      await trackInFlightReads(page);
      await page.goto("/");
      const chooser = page.getByRole("region", { name: "Example workspace" });
      await chooser.getByRole("button", { name: new RegExp(`\\b${role}\\b`) }).click();
      // The role's start screen is a path of its own (/my-work for every role but the operator).
      await expect(chooser).toHaveCount(0);
      await page.waitForURL((url) => url.pathname === startHref({ workspaceId: "approval-example", memberId: `example-${roleKeys[role]}`, role: roleKeys[role] }));
      const found = await violationsOnPage(page, `${role} start`);
      const keys: readonly ViewKey[] = role === "Participant"
        ? ["assigned-policies"]
        : roleViewKeys[roleKeys[role]].filter((key) => key !== "members");
      for (const key of keys) {
        await page.goto(views[key].href);
        const where = `${role} › ${views[key].label}`;
        found.push(...await violationsOnPage(page, where));
        found.push(...await scanRecords(page, where));
      }
      expect(found).toEqual([]);
    });
  }
});
