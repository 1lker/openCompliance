import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockOperatorWorld, northwindWorld, operator } from "./support/auditTeamMocks";
import { chooseAuditType } from "./support/engagementAssurance";
import { continueToEvidence, fillEngagementScope, openEngagementDrawer, trayCount } from "./support/engagementPicker";
import { chosenPerson } from "./support/personPicker";
import { expectBlockedWithDescribedReason, expectBlockedWithReason } from "./support/submitReason";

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
  await page.route("**/api/audit-engagements*", (route) => route.request().method() === "POST"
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

test("a create refused for the person's role keeps the drawer and its input, and Back waits until the refusal ends", async ({ page }) => {
  const { world, drawer } = await openDrawer(page);
  let refused = true;
  let posts = 0;
  await page.route("**/api/audit-engagements*", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    posts += 1;
    return refused ? route.fulfill({ status: 403, json: { error: "role_not_allowed" } }) : route.fallback();
  });

  await fillEngagementScope(page);
  await continueToEvidence(drawer);
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await createButton(drawer).click();

  // The refusal stays in the drawer, with everything entered, so it can still be copied.
  await expect(drawer.getByRole("alert").filter({ hasText: "permission" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
  // Leaving the step would end the refusal and take the drawer with it, so Back says it is unavailable instead.
  await expectBlockedWithDescribedReason(backButton(drawer));
  await expect(drawer.getByRole("checkbox", { name: "Production change approval", exact: true })).toBeChecked();

  // Create tries again, and once it goes through the drawer closes and Back is not left behind.
  refused = false;
  await createButton(drawer).click();
  await expect(drawer).toHaveCount(0);
  expect(posts).toBe(2);
  expect(world.writes.filter(({ path }) => path === "/api/audit-engagements")).toHaveLength(1);
});

test("a retry that fails for another reason keeps the refusal, so Back still waits, and a retry that saves closes the drawer", async ({ page }) => {
  const { world, drawer } = await openDrawer(page);
  let answer: 403 | 503 | "save" = 403;
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    if (answer === "save") return route.fallback();
    return route.fulfill({ status: answer, json: { error: answer === 403 ? "role_not_allowed" : "unavailable" } });
  });

  await fillEngagementScope(page);
  await continueToEvidence(drawer);
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await createButton(drawer).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "permission" })).toBeVisible();
  await expectBlockedWithDescribedReason(backButton(drawer));

  // The server is down for the retry: the refusal it retried still stands, so Back keeps waiting.
  answer = 503;
  await createButton(drawer).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not create the audit engagement" })).toBeVisible();
  await expectBlockedWithDescribedReason(backButton(drawer));
  await expect(drawer.getByRole("checkbox", { name: "Production change approval", exact: true })).toBeChecked();

  answer = "save";
  await createButton(drawer).click();
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
  expect(world.writes.filter(({ path }) => path === "/api/audit-engagements")).toHaveLength(1);
});

test("Back comes back once a refusal ends without closing the drawer", async ({ page }) => {
  const { drawer } = await openDrawer(page);
  let signedIn = true;
  await page.route("**/api/session", (route) => signedIn
    ? route.fulfill({ json: operator })
    : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/audit-engagements", (route) => route.request().method() === "POST"
    ? route.fulfill({ status: 401, json: { error: "sign_in_required" } })
    : route.fallback());

  await fillEngagementScope(page);
  await continueToEvidence(drawer);
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  signedIn = false;
  await createButton(drawer).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "Your session ended" })).toBeVisible();
  await expectBlockedWithDescribedReason(backButton(drawer));

  // Signed in again in another tab: the next session check ends the refusal, and the drawer keeps what was chosen.
  signedIn = true;
  await expect.poll(async () => {
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    return backButton(drawer).isEnabled();
  }).toBe(true);
  await expect(drawer.getByRole("alert").filter({ hasText: "Your session ended" })).toHaveCount(0);
  await backButton(drawer).click();
  await expect(drawer.getByLabel("Engagement title")).toHaveValue("Northwind December sample");
  await continueToEvidence(drawer);
  await expect(drawer.getByRole("checkbox", { name: "Production change approval", exact: true })).toBeChecked();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
});

test("a refusal that names a first-step field sends the person back to the first step with what was entered", async ({ page }) => {
  const { drawer } = await openDrawer(page);
  let answer = { status: 422, error: "iso27001_soa_not_approved" };
  await page.route("**/api/audit-engagements*", (route) => route.request().method() === "POST"
    ? route.fulfill({ status: answer.status, json: { error: answer.error } })
    : route.fallback());

  await fillEngagementScope(page);
  await continueToEvidence(drawer);
  await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();

  for (const [refusal, message] of [
    [{ status: 422, error: "iso27001_soa_not_approved" }, "Only an approved ISO 27001 Statement of Applicability version can be selected."],
    [{ status: 404, error: "not_found" }, "The reviewer, framework pack, a scope entry or a selected record is unavailable in this workspace."],
    [{ status: 400, error: "invalid_input" }, "Check the title, the lead reviewer, the dates and the selected items."],
  ] as const) {
    answer = refusal;
    await createButton(drawer).click();

    await expect(drawer.getByRole("alert").filter({ hasText: message })).toBeVisible();
    await expect(continueButton(drawer)).toBeEnabled();
    await expect(createButton(drawer)).toHaveCount(0);
    await expect(drawer.getByLabel("Engagement title")).toHaveValue("Northwind December sample");

    await continueToEvidence(drawer);
    await expect(drawer.getByRole("checkbox", { name: "Production change approval", exact: true })).toBeChecked();
  }
});

test(
  "a double-click on Continue after Back opens the evidence step and does not press Create",
  { tag: "@webkit" },
  async ({ page }) => {
    const { world, drawer } = await openDrawer(page);
    await fillEngagementScope(page);
    await continueToEvidence(drawer);
    await drawer.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
    await backButton(drawer).click();
    await expect(continueButton(drawer)).toBeVisible();

    await continueButton(drawer).dblclick();

    await expect(evidenceHeading(drawer)).toBeVisible();
    await expect(createButton(drawer)).toBeEnabled();
    await expect(createButton(drawer)).not.toHaveAttribute("aria-busy", "true");
    await expect(backButton(drawer)).toBeEnabled();
    expect(world.writes.filter(({ path }) => path === "/api/audit-engagements")).toHaveLength(0);
  },
);
