import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";

// Shared data surfaces (IAN-842): the facts strip of a record and of a drawer.

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

/** How many lines a box's text takes: text rects that start below the previous line's bottom open a new line. */
async function textLines(element: Locator): Promise<number> {
  return element.evaluate((node) => {
    const range = document.createRange();
    const rects: DOMRect[] = [];
    const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
    for (let text = walker.nextNode(); text; text = walker.nextNode()) {
      if (!text.textContent?.trim()) continue;
      range.selectNodeContents(text);
      for (const rect of range.getClientRects()) if (rect.width > 1 && rect.height > 1) rects.push(rect);
    }
    rects.sort((a, b) => a.top - b.top);
    let lines = 0;
    let bottom = Number.NEGATIVE_INFINITY;
    for (const rect of rects) {
      if (rect.top >= bottom - 1) {
        lines += 1;
        bottom = rect.bottom;
      } else {
        bottom = Math.max(bottom, rect.bottom);
      }
    }
    return lines;
  });
}

async function expectFactValuesOnOneLine(facts: Locator, label: string) {
  for (const value of await facts.locator("dd").all()) {
    const text = ((await value.textContent()) ?? "").trim();
    expect(await textLines(value), `${label}: "${text}" stays on one line`).toBe(1);
  }
}

const csvSourceName = "Jira Service Management change requests for the production sites";

async function mockChangeRegister(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/changes(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      changes: [],
      total: 0,
      nextAfter: null,
      settings: { emergencyApprovalWindowHours: null, updatedAt: null, updatedBy: null },
    },
  }));
  await page.route(/\/api\/changes\/systems(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, systems: [], nextAfter: null } }));
  await page.route("**/api/changes/imports/preview", (route) => route.fulfill({
    json: {
      access: operator,
      sourceName: csvSourceName,
      summary: { totalRows: 1, newCount: 1, duplicateCount: 0, invalidCount: 0 },
      rows: [{
        rowNumber: 2,
        status: "new",
        title: "Update SSO session timeout",
        category: "idp-and-sso-policies",
        changeType: "normal",
        externalRef: "CHG-1001",
        systemName: null,
        existingChangeId: null,
        error: null,
      }],
    },
  }));
}

test("a drawer's facts keep a long value on one line by turning into label and value pairs when the row does not fit", async ({ page }) => {
  await mockChangeRegister(page);
  await page.setViewportSize({ width: 1024, height: 768 });
  await page.goto("/changes");
  await page.getByRole("button", { name: "Import CSV", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import changes from CSV" });
  await drawer.getByRole("textbox", { name: /^Source name/ }).fill(csvSourceName);
  await drawer.getByRole("radio", { name: "Paste CSV text" }).click();
  await drawer.getByRole("textbox", { name: /^CSV content/ }).fill("title,category,change_type\nUpdate SSO session timeout,idp-and-sso-policies,normal");
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();
  const facts = drawer.locator(".oc-facts").first();
  await expect(facts.locator("dt")).toHaveCount(5);

  // The source name and the four counts cannot share one row in the drawer: one fact per line, no value wrapped.
  const labelTops = async () => Promise.all((await facts.locator("dt").all()).map(async (term) => Math.round((await term.boundingBox())!.y)));
  await expect.poll(async () => new Set(await labelTops()).size).toBe(5);
  await expectFactValuesOnOneLine(facts, "1024");
});
