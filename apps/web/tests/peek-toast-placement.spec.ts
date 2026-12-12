import { expect, test, type Locator } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const original: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: person(operator.memberId, "Oscar Operator"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-12",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: operator.memberId,
  revisedAt: "2026-12-02T12:00:00Z",
};
const saved: Control = {
  ...original,
  revision: 2,
  objective: "Record an independent review before production changes are released.",
  revisedAt: "2026-12-03T10:00:00Z",
};

async function box(locator: Locator, name: string) {
  const found = await locator.boundingBox();
  expect(found, `${name} box`).not.toBeNull();
  return found!;
}

test("a toast raised by a save from a peek stays clear of the peek's footer buttons", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  let current = original;
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    }
    current = saved;
    return route.fulfill({ status: 200, json: { access: operator, control: saved } });
  });

  await page.goto(`/controls?peek=control%3A${original.id}`);
  const peek = page.getByRole("dialog", { name: original.title, exact: true });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "More control actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByLabel("Objective").fill(saved.objective);
  await form.getByRole("button", { name: "Save revision" }).click();

  const toast = notifications(page).locator(".astryx-toast").filter({ hasText: "Control revision saved." });
  await expect(toast).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(peek.getByText(saved.objective, { exact: true })).toBeVisible();
  await waitForFiniteAnimations(page);

  const footerControls = await peek.locator(".oc-actions").last().locator("button:visible, a[href]:visible").all();
  expect(footerControls.length, "the peek footer shows its actions").toBeGreaterThan(0);
  const toastBox = await box(toast, "toast");
  for (const control of footerControls) {
    const name = (await control.textContent())?.trim() || (await control.getAttribute("aria-label")) || "footer action";
    const controlBox = await box(control, name);
    const overlaps = toastBox.x < controlBox.x + controlBox.width
      && controlBox.x < toastBox.x + toastBox.width
      && toastBox.y < controlBox.y + controlBox.height
      && controlBox.y < toastBox.y + toastBox.height;
    expect(overlaps, `the toast covers "${name}" in the peek footer`).toBe(false);
  }
  await expect(toast, "the toast is still on screen when the footer is measured").toBeVisible();
});
