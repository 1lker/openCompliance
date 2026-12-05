import { expect, test } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
import { evidenceItems, mockEvidenceItems, offeredChange, openControl } from "./support/evidenceItems";

test("an adopted control lists each evidence item with its type, cadence, providing role and state", async ({ page }) => {
  await mockEvidenceItems(page);
  const section = await openControl(page);
  const row = (name: string) => section.getByRole("listitem").filter({ hasText: name });

  const stale = row(evidenceItems[0].name);
  await expect(stale.getByText(/^Stale · collected/)).toBeVisible();
  await expect(stale.locator('time[datetime="2026-06-30"]')).toBeVisible();
  await expect(stale.getByText("Recurring evidence · Every quarter · IT · Suggested")).toBeVisible();
  await expect(row(evidenceItems[1].name).getByText(/^Current · evidence/)).toBeVisible();
  await expect(row(evidenceItems[2].name).getByText("Missing", { exact: true })).toBeVisible();
  const required = row(evidenceItems[3].name);
  await expect(required.getByText("Missing", { exact: true })).toBeVisible();
  await expect(required.getByText("Document · When it happens · Security · Required")).toBeVisible();
  const notApplicable = row(evidenceItems[4].name);
  await expect(notApplicable.getByText("Not applicable", { exact: true })).toBeVisible();
  await expect(notApplicable.getByText(/^Reason: No production database/)).toBeVisible();
  await expect(notApplicable.getByText("Daniel Okafor", { exact: true })).toBeVisible();
  await expect(section.getByText(/sha256:/)).toHaveCount(0);
  await expect(section.getByText("daniel-okafor")).toHaveCount(0);

  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("not applicable needs a reason, and a document version is linked to one item with its evidence date", async ({ page }) => {
  const writes: { path: string; body: Record<string, unknown> }[] = [];
  await mockEvidenceItems(page, writes);
  const section = await openControl(page);
  const removals = section.getByRole("listitem").filter({ hasText: evidenceItems[2].name });

  await removals.getByRole("button", { name: `More actions for ${evidenceItems[2].name}` }).click();
  await page.getByRole("menuitem", { name: "Mark not applicable" }).click();
  const drawer = page.getByRole("dialog", { name: "Mark not applicable" });
  await expect(drawer.getByText("Enter the reason.")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Mark not applicable" })).toBeDisabled();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("textbox", { name: "Reason" }).fill("Reviews have removed nothing this year.");
  await drawer.getByRole("button", { name: "Mark not applicable" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes[0]).toEqual({
    path: "revisions",
    body: expect.objectContaining({
      workspaceId: "northwind", memberId: "priya-shah", expectedRevision: 1, status: "not_applicable",
      notApplicableReason: "Reviews have removed nothing this year.", name: evidenceItems[2].name,
    }),
  });

  const required = section.getByRole("listitem").filter({ hasText: evidenceItems[3].name });
  await required.getByRole("button", { name: `More actions for ${evidenceItems[3].name}` }).click();
  await page.getByRole("menuitem", { name: "Link document" }).click();
  const link = page.getByRole("dialog", { name: "Link document" });
  await link.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Q3 removals log" }).click();
  await expect(link.getByRole("combobox", { name: "Version" })).toContainText("Version 1");
  await link.getByLabel("Evidence date").fill("2026-10-03");
  await link.getByRole("button", { name: "Link version" }).click();
  await expect(link).toHaveCount(0);
  expect(writes[1]).toEqual({
    path: "documents",
    body: expect.objectContaining({ documentId: "9", version: 1, evidenceOn: "2026-10-03" }),
  });
  await expect(required.getByText(/^Current · evidence/)).toBeVisible();
});

test("library items a control does not hold are offered and added only when chosen", async ({ page }) => {
  const writes: { path: string; body: Record<string, unknown> }[] = [];
  await mockEvidenceItems(page, writes);
  const section = await openControl(page);
  await expect(section.getByText(/The starter library lists 1 evidence item/)).toBeVisible();
  await section.getByRole("button", { name: "Review items" }).click();
  const drawer = page.getByRole("dialog", { name: "Starter library items" });
  await expect(drawer.getByRole("checkbox", { name: offeredChange.shipped.name })).toBeChecked();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("button", { name: "Add chosen items" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    path: "library-changes",
    body: expect.objectContaining({ version: 1, libraryItemIds: [offeredChange.libraryItemId] }),
  }]);
  await expect(section.getByText(/The starter library lists/)).toHaveCount(0);
});

test("an item's history lists every revision with who made it and when", async ({ page }) => {
  await mockEvidenceItems(page);
  const section = await openControl(page);
  const name = evidenceItems[4].name;
  await section.getByRole("listitem").filter({ hasText: name })
    .getByRole("button", { name: `More actions for ${name}` }).click();
  await page.getByRole("menuitem", { name: "View history" }).click();
  const history = page.getByRole("dialog", { name: "Item history" }).getByRole("list", { name: `History of ${name}` });
  const entries = history.getByRole("listitem");
  await expect(entries).toHaveCount(2);
  await expect(entries.nth(0).getByText("Revision 2 · Not applicable")).toBeVisible();
  await expect(entries.nth(0).getByText(/^Reason: No production database/)).toBeVisible();
  await expect(entries.nth(0).getByText("Daniel Okafor", { exact: true })).toBeVisible();
  await expect(entries.nth(1).getByText("Revision 1 · Active")).toBeVisible();
  await expect(entries.nth(1).getByText("Priya Shah", { exact: true })).toBeVisible();
});

test("editing a not-applicable item keeps it not applicable, and marking it applicable clears the reason", async ({ page }) => {
  const writes: { path: string; body: Record<string, unknown> }[] = [];
  await mockEvidenceItems(page, writes);
  const section = await openControl(page);
  const item = evidenceItems[4];
  const menu = section.getByRole("button", { name: `More actions for ${item.name}` });

  await menu.click();
  await page.getByRole("menuitem", { name: "Edit" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit evidence item" });
  await drawer.getByRole("textbox", { name: "Name" }).fill("Review of direct production database accounts");
  await drawer.getByRole("button", { name: "Save item" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes[0]).toEqual({
    path: "revisions",
    body: expect.objectContaining({
      expectedRevision: 2, status: "not_applicable", notApplicableReason: item.notApplicableReason,
      name: "Review of direct production database accounts",
    }),
  });

  await menu.click();
  await page.getByRole("menuitem", { name: "Mark applicable" }).click();
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1]).toEqual({
    path: "revisions",
    body: expect.objectContaining({ expectedRevision: 3, status: "active", notApplicableReason: null }),
  });
});
