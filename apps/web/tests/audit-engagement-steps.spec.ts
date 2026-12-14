import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockOperatorWorld, northwindWorld } from "./support/auditTeamMocks";
import { chooseAuditType } from "./support/engagementAssurance";
import { continueToEvidence, fillEngagementScope, openEngagementDrawer, trayCount } from "./support/engagementPicker";
import { chosenPerson } from "./support/personPicker";
import { expectBlockedWithReason } from "./support/submitReason";

// The create drawer takes the engagement in two steps: its scope and who may see it, then the evidence it holds.

async function openDrawer(page: Page) {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.goto("/?view=engagements");
  await openEngagementDrawer(page);
  return { world, drawer: page.getByRole("dialog", { name: "Create audit engagement" }) };
}

const continueButton = (drawer: Locator) => drawer.getByRole("button", { name: "Continue", exact: true });
const createButton = (drawer: Locator) => drawer.getByRole("button", { name: "Create engagement", exact: true });
const backButton = (drawer: Locator) => drawer.getByRole("button", { name: "Back", exact: true });
const evidenceHeading = (drawer: Locator) => drawer.getByRole("heading", { name: "Evidence", exact: true });

test(
  "the evidence is chosen only after the scope and access dates are valid, one primary button per step",
  { tag: "@narrow" },
  async ({ page }) => {
    const { drawer } = await openDrawer(page);

    // Step 1: no evidence yet, no way to create, and Continue waits for what the step needs.
    await expect(evidenceHeading(drawer)).toHaveCount(0);
    await expect(createButton(drawer)).toHaveCount(0);
    await expect(backButton(drawer)).toHaveCount(0);
    await expectBlockedWithReason(drawer, continueButton(drawer));

    await drawer.getByLabel("Engagement title").fill("FY2027 SOC 2 Type I");
    await chooseAuditType(page);
    await drawer.getByLabel("Audit period start").fill("2026-11-01");
    await drawer.getByLabel("Audit period end").fill("2026-11-30");
    await drawer.getByLabel("Access starts").fill("2027-03-31");
    await drawer.getByLabel("Access ends").fill("2027-01-04");
    await expectBlockedWithReason(drawer, continueButton(drawer));

    await drawer.getByLabel("Access starts").fill("2027-01-04");
    await drawer.getByLabel("Access ends").fill("2027-03-31");
    await expect(continueButton(drawer)).toBeEnabled();
    await continueToEvidence(drawer);

    // Step 2: the evidence, Back, and the only primary is Create engagement, blocked until something is chosen.
    await expect(continueButton(drawer)).toHaveCount(0);
    await expect(backButton(drawer)).toBeVisible();
    await expect(backButton(drawer)).toBeInViewport();
    await expect(createButton(drawer)).toBeInViewport();
    await expectBlockedWithReason(drawer, createButton(drawer));
    await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
    await expect(createButton(drawer)).toBeEnabled();
  },
);

test("Back keeps what was entered on both steps and Create sends all of it", async ({ page }) => {
  const { world, drawer } = await openDrawer(page);

  await fillEngagementScope(page);
  await drawer.getByRole("combobox", { name: /Lead reviewer/ }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await drawer.getByRole("checkbox", { name: "Uploaded documents" }).check();
  await continueToEvidence(drawer);
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await expect(trayCount(drawer)).toHaveText("1 of 50 selected");

  await backButton(drawer).click();
  await expect(drawer.getByLabel("Engagement title")).toHaveValue("Northwind December sample");
  await expect(drawer.getByLabel("Audit period start")).toHaveValue("1 Nov 2026");
  await expect(drawer.getByLabel("Audit period end")).toHaveValue("31 Dec 2026");
  await expect(drawer.getByLabel("Access starts")).toHaveValue("1 Dec 2026");
  await expect(drawer.getByLabel("Access ends")).toHaveValue("31 Dec 2027");
  await expect(chosenPerson(drawer, "Lead reviewer")).toContainText("Priya Shah");
  await expect(drawer.getByRole("checkbox", { name: "Uploaded documents" })).toBeChecked();
  await expect(createButton(drawer)).toHaveCount(0);

  await continueToEvidence(drawer);
  await expect(drawer.getByRole("checkbox", { name: "Production change approval", exact: true })).toBeChecked();
  await expect(trayCount(drawer)).toHaveText("1 of 50 selected");
  await createButton(drawer).click();

  await expect(drawer).toHaveCount(0);
  const writes = world.writes.filter(({ path }) => path === "/api/audit-engagements");
  expect(writes).toHaveLength(1);
  expect(writes[0]!.body).toMatchObject({
    title: "Northwind December sample",
    periodFrom: "2026-11-01",
    periodUntil: "2027-01-01",
    accessStartsOn: "2026-12-01",
    accessEndsOn: "2027-12-31",
    reviewerMemberId: "priya-shah",
    restrictedExportClasses: ["document_versions"],
  });
  expect((writes[0]!.body as { selections: unknown[] }).selections).toHaveLength(1);
});

test("a first-step answer the server refuses sends the person back to the first step", async ({ page }) => {
  const { drawer } = await openDrawer(page);
  await page.route("**/api/audit-engagements", (route) => route.request().method() === "POST"
    ? route.fulfill({ status: 422, json: { error: "access_window_too_long" } })
    : route.fallback());

  await fillEngagementScope(page);
  await continueToEvidence(drawer);
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await createButton(drawer).click();

  await expect(drawer.getByText("This access window is longer than this server allows. Choose an earlier last day.")).toBeVisible();
  await expect(drawer.getByLabel("Access ends")).toHaveValue("31 Dec 2027");
  await expect(continueButton(drawer)).toBeEnabled();
  await expect(createButton(drawer)).toHaveCount(0);
});
