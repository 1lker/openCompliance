
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { discardDialog } from "./support/discard";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { catalogResponse, catalogVendor, legalEntity, statedCertification, type CatalogVendor } from "./support/vendorCatalog";

type Vendor = components["schemas"]["Vendor"];
type Tiering = components["schemas"]["Tiering"];

const manager = {
  workspaceId: "vendor-fixture", memberId: "priya", role: "operator", presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

const tiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [],
};

const paperlane = catalogVendor({
  id: "paperlane",
  name: "Paperlane",
  service: "Document signing for contracts and approvals",
  category: "e-signature-and-documents",
  website: "https://paperlane.example",
  legalEntities: [{ ...legalEntity("Paperlane GmbH", "DE"), role: "contracting entity" }],
  trustPageUrl: "https://trust.paperlane.example/",
  securityPageUrl: "https://paperlane.example/security",
  dpaUrl: "https://paperlane.example/legal/dpa",
  subprocessorsUrl: "https://paperlane.example/legal/subprocessors",
  typicalDataAccess: ["customer-content"],
  certifications: [
    statedCertification("SOC 2 Type II", "https://trust.paperlane.example/soc2", "2026-12-03"),
    { ...statedCertification("ISO 27001", "https://trust.paperlane.example/iso", "2026-12-03"), scope: "Signing platform" },
  ],
});
const ironhost = catalogVendor({
  id: "ironhost",
  name: "Ironhost",
  service: "Managed hosting for production workloads",
  category: "cloud-infrastructure",
  legalEntities: [legalEntity("Ironhost Inc.", "US"), legalEntity("Ironhost Ltd", "IE")],
});
const catalog = [paperlane, ironhost];

function registered(vendor: Partial<Vendor> & Pick<Vendor, "id" | "name">): Vendor {
  return {
    service: "Document signing", ownerMemberId: "priya", owner: person("priya", "Priya Shah"), status: "in_use",
    dataShared: "personal", processingRole: "processor", country: "Germany", contractReference: null, contractSignedOn: null,
    dpaReference: null, dpaSignedOn: null, dpaExemptionReason: null, tier: "high", tierAnswers: {}, tierAssessedOn: null,
    lastReviewedOn: null, nextReviewOn: null, reviewState: "not_scheduled", certificateState: "no_certificate",
    certificateName: null, certificateExpiresOn: null, approvedOn: null, approvedByMemberId: null, approvedBy: null,
    approvalConditions: null, endedOn: null, dataDisposition: null, dispositionConfirmation: null, change: "created", revision: 1,
    legalEntity: null, website: null, trustPageUrl: null, securityPageUrl: null, dpaUrl: null, subprocessorsUrl: null,
    catalogVendorId: null,
    createdAt: "2026-11-02T09:00:00Z", createdByMemberId: "priya", revisedAt: "2026-11-02T09:05:00Z", revisedByMemberId: "priya",
    revisedBy: person("priya", "Priya Shah"),
    ...vendor,
  };
}

type Written = Record<string, unknown>;

/** The register, the catalog and the session of a program manager; `registerPages` answers each register read. */
async function openRegister(page: Page, options: {
  registerPages?: (search: string | null, before: string | null, catalogVendorId: string | null) => { vendors: Vendor[]; nextBefore: string | null };
  catalog?: Parameters<Page["route"]>[1];
  vendors?: CatalogVendor[];
  records?: Vendor[];
} = {}) {
  const reads: Array<{ search: string | null; before: string | null }> = [];
  const catalogReads: Array<{ catalogVendorId: string; before: string | null }> = [];
  const writes: Written[] = [];
  // A vendor the register has just created has no tier until its tier questions are answered.
  const created = registered({ id: "31", name: "Paperlane", status: "proposed", change: "created", tier: null, tierAnswers: null });
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: manager }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({ json: memberPage(manager, [[manager.memberId, "Priya Shah"]]) }));
  await page.route("**/api/vendors/catalog", options.catalog
    ?? ((route) => route.fulfill({ json: catalogResponse(manager, options.vendors ?? catalog) })));
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => {
    const request = route.request();
    if (request.method() === "POST") {
      writes.push(request.postDataJSON() as Written);
      return route.fulfill({ status: 201, json: { access: manager, vendor: created } });
    }
    const url = new URL(request.url());
    const search = url.searchParams.get("search");
    const catalogVendorId = url.searchParams.get("catalogVendorId");
    const before = url.searchParams.get("before");
    reads.push({ search, before });
    if (catalogVendorId !== null) catalogReads.push({ catalogVendorId, before });
    const result = options.registerPages?.(search, before, catalogVendorId) ?? { vendors: [], nextBefore: null };
    return route.fulfill({ json: { access: manager, tiering, vendors: result.vendors, total: result.vendors.length, nextBefore: result.nextBefore } });
  });
  for (const vendor of [created, registered({ id: "3", name: "Paperlane" }), ...(options.records ?? [])]) {
    await page.route(`**/api/vendors/${vendor.id}`, (route) =>
      route.fulfill({ json: { access: manager, tiering, vendor, reviews: [], revisions: [vendor], revisionsNextBefore: null } }));
  }
  await page.goto("/?view=vendors");
  await expect(page.getByRole("heading", { name: "Vendors", exact: true, level: 1 })).toBeVisible();
  return { reads, catalogReads, writes };
}

async function openAddDrawer(page: Page) {
  await page.getByRole("button", { name: "Add vendor", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add vendor", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

function catalogPicker(drawer: Locator) {
  return drawer.getByRole("combobox", { name: /^Start from a catalog vendor/ });
}

async function pickVendor(page: Page, drawer: Locator, name: string) {
  const picked = drawer.getByRole("button", { name: /^Start from a catalog vendor/ });
  if (await picked.isVisible()) await picked.click();
  else await catalogPicker(drawer).click();
  await catalogPicker(drawer).fill(name);
  await page.getByRole("option", { name: new RegExp(`^${name}`) }).click();
}

function field(drawer: Locator, name: string) {
  return drawer.getByRole("textbox", { name: new RegExp(`^${name}`) });
}

async function answerOwnUse(page: Page, drawer: Locator) {
  await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Internal data", exact: true }).click();
  await drawer.getByRole("combobox", { name: /^Processing role/ }).click();
  await page.getByRole("option", { name: "Not a processor", exact: true }).click();
}

test("picking a catalog vendor fills what the catalog knows, leaves the operator's answers empty, and saves what the form shows", async ({ page }) => {
  const { writes } = await openRegister(page);
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });

  const search = catalogPicker(drawer);
  await search.fill("signing");
  await expect(page.getByRole("option", { name: /^Paperlane/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Ironhost/ })).toHaveCount(0);
  await search.fill("");
  await expect(page.getByRole("option")).toHaveCount(catalog.length);
  await page.getByRole("option", { name: /^Paperlane/ }).click();

  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
  await expect(field(drawer, "Legal entity")).toHaveValue("Paperlane GmbH");
  await expect(field(drawer, "Service provided")).toHaveValue(paperlane.service);
  await expect(field(drawer, "Country")).toHaveValue("Germany");
  await expect(field(drawer, "Website")).toHaveValue("https://paperlane.example");
  await expect(field(drawer, "Trust page")).toHaveValue("https://trust.paperlane.example/");
  await expect(field(drawer, "Security page")).toHaveValue("https://paperlane.example/security");
  await expect(field(drawer, "Subprocessor list")).toHaveValue("https://paperlane.example/legal/subprocessors");
  // The catalog's agreement is offered under its field and not filled in: it counts only once the operator uses it.
  await expect(field(drawer, "Data processing agreement link")).toHaveValue("");
  await expect(drawer.getByRole("link", { name: /^https:\/\/paperlane\.example\/legal\/dpa/ })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Use this link", exact: true })).toBeVisible();
  // Data shared and the processing role are the operator's own answers: nothing saves until both are given.
  await expect(add).toBeDisabled();

  await field(drawer, "Service provided").fill("Document signing for the sales team");
  await field(drawer, "Legal entity").fill("Paperlane Inc.");
  await field(drawer, "Trust page").fill("https://paperlane.example/trust");
  await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Personal data", exact: true }).click();
  await expect(add).toBeDisabled();
  await drawer.getByRole("combobox", { name: /^Processing role/ }).click();
  await page.getByRole("option", { name: "Processor", exact: true }).click();
  await expect(add).toBeEnabled();
  await add.click();

  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toEqual({
    workspaceId: manager.workspaceId, memberId: manager.memberId, requestId: expect.any(String),
    name: "Paperlane", service: "Document signing for the sales team", country: "Germany", ownerMemberId: "priya",
    dataShared: "personal", processingRole: "processor",
    contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null,
    legalEntity: "Paperlane Inc.", website: "https://paperlane.example", trustPageUrl: "https://paperlane.example/trust",
    securityPageUrl: "https://paperlane.example/security",
    dpaUrl: null, subprocessorsUrl: "https://paperlane.example/legal/subprocessors",
    catalogVendorId: "paperlane",
  });
});

test("without a catalog the form still adds a vendor by hand, and a catalog that failed to load can be read again", async ({ page }) => {
  let answer: "absent" | "unavailable" | "malformed" | "ok" = "absent";
  const { writes } = await openRegister(page, {
    catalog: (route) => {
      if (answer === "ok") return route.fulfill({ json: catalogResponse(manager, catalog) });
      if (answer === "malformed") return route.fulfill({ json: { access: manager, formatVersion: 1, note: "No list" } });
      return route.fulfill({ status: answer === "absent" ? 404 : 503, json: { error: answer } });
    },
  });
  // A server with no catalog to give is not a failure: the picker stays away and the form works without it.
  let drawer = await openAddDrawer(page);
  await expect(field(drawer, "Name")).toBeVisible();
  await expect(catalogPicker(drawer)).toHaveCount(0);
  await expect(drawer.getByRole("alert")).toHaveCount(0);
  await field(drawer, "Name").fill("Paperlane");
  await field(drawer, "Service provided").fill("Document signing");
  await answerOwnUse(page, drawer);
  await field(drawer, "Country").fill("Germany");
  await drawer.getByRole("button", { name: "Add vendor", exact: true }).click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);

  // A catalog the server could not read, or read without its list, is offered again with Retry; a pick works once it can.
  for (const failure of ["unavailable", "malformed"] as const) {
    answer = failure;
    await page.goto("/?view=vendors");
    drawer = await openAddDrawer(page);
    const retry = drawer.getByRole("button", { name: "Retry", exact: true });
    await expect(retry, failure).toBeVisible({ timeout: 20_000 });
    answer = "ok";
    await retry.click();
    await expect(catalogPicker(drawer)).toBeEnabled();
    await pickVendor(page, drawer, "Paperlane");
    await expect(field(drawer, "Name"), failure).toHaveValue("Paperlane");
    await page.keyboard.press("Escape");
    await discardDialog(page).getByRole("button", { name: "Discard changes" }).click();
    await expect(drawer).toBeHidden();
  }
});
