import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { EvidenceDocument } from "../src/evidence-documents/transport";
import type { components } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

/** Links between records open the record they name, and a link to a record that cannot be shown says so in place. */

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const control: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Changes to production are approved by someone other than the author.",
  scope: "Production repositories",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: person("priya-shah", "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  reviewIntervalMonths: 12,
  reviewDueOn: "2027-03-01",
  createdByMemberId: "priya-shah",
  createdAt: "2026-03-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: "priya-shah",
  revisedBy: person("priya-shah", "Priya Shah"),
  revisedAt: "2026-06-01T09:00:00Z",
};

async function signedIn(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: ["priya-shah"], nextAfter: null } }));
}

/** The control's revision history, its linked policies and its reviews, as the control page reads them. */
async function routeControl(page: Page, current: () => Control) {
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [current()], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => route.request().method() === "GET"
    ? route.fulfill({ json: { access: operator, revisions: [current()], nextBefore: null } })
    : route.fallback());
  await page.route("**/api/controls/12/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/reviews", (route) => route.fulfill({ json: {
    access: operator, reviews: [], nextBefore: null,
    schedule: { intervalMonths: 12, dueOn: "2027-03-01", state: null, revision: current().revision, intervalMonthsMax: 12 },
  } }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));
}

test("a control link that names no revision opens the control's current revision", async ({ page }) => {
  await signedIn(page);
  await routeControl(page, () => control);

  // Frameworks, Policies, Tests and Connector coverage link a control by its ID alone.
  await page.goto("/controls?control=12");
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toBeVisible();
  await expect(page.getByRole("region", { name: control.title, exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to controls" })).toHaveCount(0);
});

test("a control link with a revision that is not a revision number still says the control is unavailable", async ({ page }) => {
  await signedIn(page);
  const reads: string[] = [];
  await page.route("**/api/controls/12/revisions*", (route) => {
    reads.push(route.request().url());
    return route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } });
  });

  await page.goto("/controls?control=12&revision=first");
  await expect(page.getByRole("link", { name: "Back to controls" })).toHaveAttribute("href", "/controls");
  await expect(page.getByRole("region", { name: control.title, exact: true })).toHaveCount(0);
  expect(reads).toEqual([]);
});

test("the control page is titled by the control under a Controls breadcrumb, and its primary action edits it", async ({ page }) => {
  await signedIn(page);
  let current = control;
  await routeControl(page, () => current);
  const posted: components["schemas"]["ReviseControl"][] = [];
  await page.route("**/api/controls/12/revisions", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    posted.push(body);
    current = { ...control, title: body.title, revision: 3, revisedAt: "2026-12-06T09:00:00Z" };
    return route.fulfill({ status: 201, json: { access: operator, control: current } });
  });

  await page.goto("/controls?control=12&revision=2");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  const crumbs = page.getByRole("navigation", { name: "Control navigation" });
  await expect(crumbs.getByRole("link", { name: "Controls" })).toHaveAttribute("href", "/controls");
  // The control's sections sit one level under its title.
  await expect(page.getByRole("heading", { level: 2, name: "Reviews", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByLabel("Title").fill("Approve production releases twice");
  await form.getByRole("button", { name: "Save revision" }).click();

  await expect(form).toHaveCount(0);
  expect(posted).toHaveLength(1);
  expect(posted[0]).toMatchObject({ expectedRevision: 2, title: "Approve production releases twice" });
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Approve production releases twice");
});

test("an unknown check keeps the Evidence sections and offers no upload", async ({ page }) => {
  await signedIn(page);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));

  await page.goto("/evidence?check=not-a-check");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Checks", exact: true })).toHaveAttribute("aria-current", "true");
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
});

test("a vendor link with a malformed ID reads as not found, with a heading and a way back, not as a failure to retry", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await signedIn(page);
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, vendors: [], total: 0, nextBefore: null,
    tiering: { formatVersion: 1, note: "", dataShared: { source: "", tiers: {} }, questions: [], tiers: [] },
  } }));
  await page.route("**/api/vendors/not-a-vendor", (route) => route.fulfill({ status: 400, json: { error: "invalid_id" } }));

  await page.goto("/vendors?vendor=not-a-vendor");
  await expect(page.getByRole("heading", { name: "Vendor not found", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await page.getByRole("button", { name: "Back to vendors" }).click();
  await expect(page).toHaveURL("/vendors");
});

test("a framework link that cannot name a framework says so instead of showing the list", async ({ page }) => {
  await signedIn(page);
  const packReads: string[] = [];
  await page.route("**/api/framework-packs**", (route) => {
    packReads.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json: { access: operator, packs: [] } });
  });

  await page.goto("/frameworks?pack=not-a-framework");
  await expect(page.getByRole("heading", { name: "Framework unavailable" })).toBeVisible();
  await expect(page.getByRole("link", { name: "All frameworks" })).toHaveAttribute("href", "/frameworks");
  await expect(page.getByRole("button", { name: "Import custom pack" })).toHaveCount(0);
  expect(packReads).toEqual([]);
});

test("a document link with a malformed ID reads as not found beside the list", async ({ page }) => {
  await signedIn(page);
  const document: EvidenceDocument = {
    id: "1", title: "Access review", classification: "confidential",
    ownerMemberId: operator.memberId, owner: person(operator.memberId, "Priya Shah"),
    createdByMemberId: operator.memberId, createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-12-01T09:00:00Z",
    versionCount: 1,
    currentVersion: {
      version: 1, digest: `sha256:${"a".repeat(64)}`, sizeBytes: 2048, contentType: "application/pdf",
      fileName: "Access review.pdf", uploadedByMemberId: operator.memberId, uploadedBy: person(operator.memberId, "Priya Shah"),
      uploadedAt: "2026-12-01T09:00:00Z",
    },
  };
  const detailReads: string[] = [];
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, limits: null, documents: [document], total: 1, nextBefore: null } }));
  await page.route(/\/api\/documents\/[^/?]+(?:\?|$)/, (route) => {
    detailReads.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/evidence?section=documents&document=not-a-document");
  await expect(page.getByRole("heading", { name: "Document unavailable" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Access review" })).toBeVisible();
  expect(detailReads).toEqual([]);
  await page.getByRole("button", { name: "Back to documents" }).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("section") === "documents" && !url.searchParams.has("document"));
});
