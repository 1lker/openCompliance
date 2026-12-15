import { expect, test } from "@playwright/test";
import type { MessageTemplate } from "../src/auditor-review/templateTransport";
import { mockOperatorWorkspace, operator } from "./support/headerViews";

test("workspace administrators retry, add, edit and confirm deletion of a shared reply", { tag: "@matrix" }, async ({ page }) => {
  await mockOperatorWorkspace(page);
  let failed = false;
  let rows: MessageTemplate[] = [];
  await page.route("**/api/external-findings/message-templates**", (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      if (failed) return route.fulfill({ json: rows });
      failed = true;
      return route.fulfill({ status: 500, json: { error: "access_unavailable" } });
    }
    const body = request.postDataJSON();
    expect(body).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId });
    if (request.method() !== "POST") {
      expect(request.url()).toMatch(/message-templates\/scope$/);
      expect(body.revision).toBe(rows[0]?.revision);
    }
    if (request.method() === "DELETE") {
      rows = [];
      return route.fulfill({ status: 204 });
    }
    rows = [{ id: "scope", revision: (body.revision ?? 0) + 1, title: body.title, message: body.message }];
    return route.fulfill({ json: rows[0] });
  });
  await page.goto("/settings/workspace");
  const region = page.getByRole("region", { name: "Message templates" });
  await region.getByRole("button", { name: "Retry" }).click();
  await expect(region.getByText("No workspace templates")).toBeVisible();
  await region.getByRole("button", { name: "Add template" }).click();
  const editor = page.getByRole("dialog", { name: /^(Add|Edit) template/ });
  const name = editor.getByRole("textbox", { name: /Template name/ });
  await name.fill("x".repeat(161));
  await expect(editor.getByText("Use 160 characters or fewer.")).toBeVisible();
  await name.fill("Scope");
  await editor.getByRole("textbox", { name: /^Message/ }).fill("Confirm scope.");
  await editor.getByRole("button", { name: "Save template" }).click();
  await expect(region.getByText("Confirm scope.")).toBeVisible();
  const menu = region.getByRole("button", { name: /Actions for Scope/ });
  await menu.click();
  await page.getByRole("menuitem", { name: "Edit template" }).click();
  await editor.getByRole("textbox", { name: /^Message/ }).fill("Confirm dates.");
  await editor.getByRole("button", { name: "Save template" }).click();
  await expect(region.getByText("Confirm dates.")).toBeVisible();
  await menu.click();
  await page.getByRole("menuitem", { name: "Delete template" }).click();
  expect(rows).toHaveLength(1);
  await page.getByRole("alertdialog").getByRole("button", { name: "Delete template" }).click();
  await expect(region.getByText("No workspace templates")).toBeVisible();
});
