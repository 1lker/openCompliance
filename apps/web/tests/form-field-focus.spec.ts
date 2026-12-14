import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { chosenPerson, memberPage } from "./support/personPicker";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };

async function openNewControl(page: Page, onCreate: (body: components["schemas"]["CreateControl"]) => { status: number; json: unknown }) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: memberPage(operator, [["alpha-operator", "Oscar Operator"]]) }));
  await page.route(controlsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, controls: [], nextBefore: null } });
    return route.fulfill(onCreate(route.request().postDataJSON() as components["schemas"]["CreateControl"]));
  });
  await page.goto("/?view=controls");
  await page.getByRole("button", { name: "New control" }).click();
  const form = page.getByRole("dialog", { name: "New control" });
  await form.getByLabel("Title").fill("Approve production releases");
  await form.getByLabel("Objective").fill("Record a review before production changes are released.");
  await form.getByLabel("Scope").fill("Production repositories");
  await expect(chosenPerson(form, "Control owner")).toHaveText("Oscar Operator");
  await form.getByRole("radio", { name: "Excluded" }).check();
  await form.getByLabel("Next review date").fill("2027-02-12");
  return form;
}

test("submitting with one invalid field moves focus to that field", async ({ page }) => {
  const writes: unknown[] = [];
  const form = await openNewControl(page, (body) => {
    writes.push(body);
    return { status: 500, json: { error: "internal" } };
  });
  await form.getByRole("button", { name: "Save control" }).click();
  const rationale = form.getByLabel("Applicability rationale");
  await expect(rationale).toHaveAttribute("aria-invalid", "true");
  await expect(rationale).toBeFocused();
  expect(writes).toEqual([]);
});

test("a field the server refuses shows on that field and takes focus", async ({ page }) => {
  const writes: unknown[] = [];
  const form = await openNewControl(page, (body) => {
    writes.push(body);
    return { status: 400, json: { error: "exclusion_rationale_required" } };
  });
  const rationale = form.getByLabel("Applicability rationale");
  await rationale.fill("Hosted by the partner.");
  await form.getByRole("button", { name: "Save control" }).click();
  await expect.poll(() => writes.length).toBe(1);
  await expect(rationale).toHaveAttribute("aria-invalid", "true");
  await expect(rationale).toBeFocused();
  await expect(form).toBeVisible();
});
