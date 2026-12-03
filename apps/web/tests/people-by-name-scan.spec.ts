import { expect, test, type Page } from "@playwright/test";
import { roleViewKeys, views, type ViewKey } from "../src/workspace-nav";

const project = process.env.OPEN_COMPLIANCE_EXAMPLE_TEST_PROJECT;
const origin = process.env.OPEN_COMPLIANCE_BASE_URL;
const memberIdPattern = /example-(operator|reviewer|tester|participant)/;
const roles = ["Operator", "Reviewer", "Tester", "Participant"] as const;
const roleKeys = {
  Operator: "operator",
  Reviewer: "reviewer",
  Tester: "tester",
  Participant: "participant",
} as const;

test.use({ trace: "off", screenshot: "off", video: "off" });
test.skip(!project || !origin, "Run the isolated Docker approval example to exercise this spec.");
test.setTimeout(240_000);

async function settle(page: Page) {
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("status", { name: /^Loading/ })).toHaveCount(0);
}

/** Every line of rendered text that names a member by ID, with the place it was found. */
async function memberIdLines(page: Page, where: string): Promise<string[]> {
  await settle(page);
  const text = await page.locator("body").innerText();
  return text.split("\n").filter((line) => memberIdPattern.test(line)).map((line) => `${where}: ${line.trim()}`);
}

/** Opens the first record of a register, then each of its tabs, and scans every one. */
async function scanFirstRecord(page: Page, where: string): Promise<string[]> {
  const opener = page.getByRole("table").first().getByRole("row").nth(1).locator("a, button").first();
  if (!(await opener.isVisible().catch(() => false))) return [];
  await opener.click();
  const found = await memberIdLines(page, `${where} › record`);
  const tabs = page.getByRole("tab");
  for (let index = 0; index < await tabs.count(); index += 1) {
    const tab = tabs.nth(index);
    const name = (await tab.innerText()).trim();
    await tab.click();
    found.push(...await memberIdLines(page, `${where} › record › ${name}`));
  }
  return found;
}

for (const role of roles) {
  test(`${role}: no screen names a person by member ID`, async ({ page }) => {
    await page.goto("/");
    const chooser = page.getByRole("region", { name: "Example workspace" });
    await chooser.getByRole("button", { name: new RegExp(`^${role}`) }).click();
    await page.waitForURL((url) => url.pathname === "/" || url.search.length > 0);
    const found = await memberIdLines(page, `${role} start`);
    const keys: readonly ViewKey[] = role === "Participant"
      ? ["assigned-policies"]
      : roleViewKeys[roleKeys[role]].filter((key) => key !== "members");
    for (const key of keys) {
      await page.goto(views[key].href);
      const where = `${role} › ${views[key].label}`;
      found.push(...await memberIdLines(page, where));
      found.push(...await scanFirstRecord(page, where));
    }
    expect(found).toEqual([]);
  });
}
