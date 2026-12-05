import { expect, test } from "@playwright/test";
import { expectHierarchy, expectNavigationHierarchy, mockWorkspace } from "./support/visualHierarchy";

test("Home reads in one type scale, one frame level and full-size touch targets", { tag: "@matrix" }, async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Home", level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent checks" }).getByRole("link", { name: /Change approval for release 4\.2/ })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Needs attention", level: 2 })).toBeVisible();
  await expectHierarchy(page);
  await expectNavigationHierarchy(page);
});

test("the controls list reads in one type scale, one frame level and full-size touch targets", { tag: "@matrix" }, async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/?view=controls");
  await expect(page.getByRole("heading", { name: "Controls", level: 1 })).toBeVisible();
  await expect(page.getByRole("table", { name: "Control definitions" })).toBeVisible();
  await expectHierarchy(page, { framed: false });
});
