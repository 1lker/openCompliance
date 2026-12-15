import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { apiDocument, documentVersion } from "./support/documents";
import { person } from "./support/people";

const access = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const owner = person(access.memberId, "Priya Shah");
const control = {
  id: "12", title: "Quarterly access review", objective: "Review access", scope: "Production",
  ownerMemberId: access.memberId, ownerActive: true, owner, applicability: "applicable",
  applicabilityRationale: null, nextReviewOn: "2027-01-12", createdByMemberId: access.memberId,
  createdAt: "2026-12-01T09:00:00Z", revision: 2, revisedByMemberId: access.memberId,
  revisedBy: owner, revisedAt: "2026-12-01T12:00:00Z",
} satisfies components["schemas"]["Control"];

async function documents(page: Page, contentTypes = ["text/plain"]) {
  const limits = { maxBytes: 8388608, contentTypes };
  const version = documentVersion({
    version: 1, digest: `sha256:${"4a".repeat(32)}`, sizeBytes: 320, contentType: "text/plain",
    fileName: "board_minutes.txt", uploadedByMemberId: access.memberId, uploadedAt: "2026-12-02T09:00:00Z",
  });
  const document = { ...apiDocument("7", "Board meeting minutes", version), classification: "restricted" };
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, limits, documents: [document], total: 1, nextBefore: null } }));
  await page.route("**/api/documents/7", (route) =>
    route.fulfill({ json: { access, limits, document, versions: [version], nextBefore: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, controls: [control], nextBefore: null } }));
  await page.goto("/evidence?section=documents");
  await expect(page.getByRole("link", { name: "Board meeting minutes" }).first()).toBeVisible();
}

test("forms require plain text storage", async ({ page }) => {
  await documents(page, ["application/pdf"]);
  await expect(page.getByRole("button", { name: "New evidence form" })).toHaveCount(0);
});

test("a reason replaces hidden answers and retries open the saved document", { tag: "@matrix" }, async ({ page }) => {
  const writes: components["schemas"]["SubmitEvidenceForm"][] = [];
  await page.route("**/api/evidence-forms", (route) => {
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "storage_unavailable" } })
      : route.fulfill({ json: { access, documentId: "7", version: 1 } });
  });
  await documents(page);
  await page.getByRole("button", { name: "New evidence form" }).click();
  const drawer = page.getByRole("dialog", { name: "New evidence form" });
  await drawer.getByRole("combobox", { name: /^Controls/ }).or(drawer.getByRole("button", { name: /^Controls/ })).first().click();
  await page.getByRole("option", { name: control.title }).click();
  await page.keyboard.press("Escape");
  await drawer.getByRole("textbox", { name: /^Attendees/ }).fill("Example board");
  await drawer.getByRole("checkbox", { name: /Not applicable/ }).check();
  const save = drawer.getByRole("button", { name: "Save evidence" });
  await save.click();
  const reason = drawer.getByRole("textbox", { name: /Why is this form/ });
  await expect(reason).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
  await reason.fill("No meeting this month");
  await save.click();
  await expect(drawer.getByText("Private document storage is unavailable.").first()).toBeVisible();
  await expect(reason).toHaveValue("No meeting this month");
  await save.click();
  await expect(page.getByRole("dialog", { name: "Board meeting minutes" })).toBeVisible();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[0]?.evidence.controls).toEqual([{ id: "12", revision: 2 }]);
  expect(writes[0]?.evidence.answers).toEqual({ kind: "not_applicable", form: "board_minutes", reason: "No meeting this month" });
});
