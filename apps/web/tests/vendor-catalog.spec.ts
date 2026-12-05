import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { catalogResponse, catalogVendor, legalEntity, statedCertification } from "./support/vendorCatalog";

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
  legalEntities: [{ ...legalEntity("Paperlane GmbH", "DE"), role: "contracting entity" }],
  trustPageUrl: "https://trust.paperlane.example/",
  securityPageUrl: "https://paperlane.example/security",
  dpaUrl: "https://paperlane.example/legal/dpa",
  subprocessorsUrl: "https://paperlane.example/legal/subprocessors",
  typicalDataAccess: ["customer-content"],
  certifications: [statedCertification("SOC 2 Type II", "https://trust.paperlane.example/soc2", "2026-12-03")],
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
    createdAt: "2026-11-02T09:00:00Z", createdByMemberId: "priya", revisedAt: "2026-11-02T09:05:00Z", revisedByMemberId: "priya",
    revisedBy: person("priya", "Priya Shah"),
    ...vendor,
  };
}

type Written = Record<string, unknown>;

/** The register, the catalog and the session of a program manager; `registerPages` answers each register read. */
async function openRegister(page: Page, options: {
  registerPages?: (search: string | null, before: string | null) => { vendors: Vendor[]; nextBefore: string | null };
  catalog?: Parameters<Page["route"]>[1];
} = {}) {
  const reads: Array<{ search: string | null; before: string | null }> = [];
  const writes: Written[] = [];
  const created = registered({ id: "31", name: "Paperlane", status: "proposed", change: "created" });
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: manager }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({ json: memberPage(manager, [[manager.memberId, "Priya Shah"]]) }));
  await page.route("**/api/vendors/catalog", options.catalog ?? ((route) => route.fulfill({ json: catalogResponse(manager, catalog) })));
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => {
    const request = route.request();
    if (request.method() === "POST") {
      writes.push(request.postDataJSON() as Written);
      return route.fulfill({ status: 201, json: { access: manager, vendor: created } });
    }
    const url = new URL(request.url());
    const search = url.searchParams.get("search");
    const before = url.searchParams.get("before");
    reads.push({ search, before });
    const result = options.registerPages?.(search, before) ?? { vendors: [], nextBefore: null };
    return route.fulfill({ json: { access: manager, tiering, vendors: result.vendors, total: result.vendors.length, nextBefore: result.nextBefore } });
  });
  for (const vendor of [created, registered({ id: "3", name: "Paperlane" })]) {
    await page.route(`**/api/vendors/${vendor.id}`, (route) =>
      route.fulfill({ json: { access: manager, tiering, vendor, reviews: [], revisions: [vendor], revisionsNextBefore: null } }));
  }
  await page.goto("/?view=vendors");
  await expect(page.getByRole("heading", { name: "Vendors", exact: true, level: 1 })).toBeVisible();
  return { reads, writes };
}

async function openAddDrawer(page: Page) {
  await page.getByRole("button", { name: "Add vendor", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Add vendor", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function pickVendor(page: Page, drawer: ReturnType<Page["getByRole"]>, name: string) {
  await drawer.getByRole("combobox", { name: /^Start from a catalog vendor/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${name}`) }).click();
}

test("picking a catalog vendor fills what the catalog knows, leaves the operator's answers empty, and saves what the form shows", { tag: "@matrix" }, async ({ page }) => {
  const { writes } = await openRegister(page);
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });

  const search = drawer.getByRole("combobox", { name: /^Start from a catalog vendor/ });
  await search.fill("signing");
  await expect(page.getByRole("option", { name: /^Paperlane/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Ironhost/ })).toHaveCount(0);
  await search.fill("");
  await expect(page.getByRole("option")).toHaveCount(catalog.length);
  await page.getByRole("option", { name: /^Paperlane/ }).click();

  await expect(drawer.getByRole("textbox", { name: /^Name/ })).toHaveValue("Paperlane");
  await expect(drawer.getByRole("textbox", { name: /^Service provided/ })).toHaveValue(paperlane.service);
  await expect(drawer.getByRole("textbox", { name: /^Country/ })).toHaveValue("Germany");
  // Data shared and the processing role are the operator's own answers: nothing saves until both are given.
  await expect(add).toBeDisabled();

  await drawer.getByRole("textbox", { name: /^Service provided/ }).fill("Document signing for the sales team");
  await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Personal data", exact: true }).click();
  await expect(add).toBeDisabled();
  await drawer.getByRole("combobox", { name: /^Processing role/ }).click();
  await page.getByRole("option", { name: "Processor", exact: true }).click();
  await expect(add).toBeEnabled();
  await add.click();

  await expect(page).toHaveURL(/vendor=31/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toEqual({
    workspaceId: manager.workspaceId, memberId: manager.memberId, requestId: expect.any(String),
    name: "Paperlane", service: "Document signing for the sales team", country: "Germany", ownerMemberId: "priya",
    dataShared: "personal", processingRole: "processor",
    contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null,
  });
});

test("a vendor whose legal entities are in several countries leaves the country to the operator", async ({ page }) => {
  await openRegister(page);
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Ironhost");
  await expect(drawer.getByRole("textbox", { name: /^Name/ })).toHaveValue("Ironhost");
  await expect(drawer.getByRole("textbox", { name: /^Country/ })).toHaveValue("");
  await drawer.getByRole("textbox", { name: /^Country/ }).fill("Ireland");
  await expect(drawer.getByRole("textbox", { name: /^Country/ })).toHaveValue("Ireland");
});

test("picking a vendor that is already in the register opens that vendor and adds none", { tag: "@matrix" }, async ({ page }) => {
  // The register's search matches part of a name, and its answer comes in pages: the exact name decides, on any page.
  const { reads, writes } = await openRegister(page, {
    registerPages: (search, before) => {
      if (search === null) return { vendors: [], nextBefore: null };
      return before === null
        ? { vendors: [registered({ id: "5", name: "Paperlane Labs" }), registered({ id: "6", name: "Old Paperlane Archive" })], nextBefore: "4" }
        : { vendors: [registered({ id: "3", name: "Paperlane" })], nextBefore: null };
    },
  });
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");

  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/vendor=3(?:&|$)/);
  await expect(page.getByRole("heading", { name: "Paperlane", exact: true, level: 1 })).toBeVisible();
  expect(reads.filter(({ search }) => search !== null)).toEqual([
    { search: "Paperlane", before: null },
    { search: "Paperlane", before: "4" },
  ]);
  expect(writes).toEqual([]);
});

test("a vendor that was offboarded does not stop the operator from adding it again", async ({ page }) => {
  const { writes } = await openRegister(page, {
    registerPages: (search) => ({
      vendors: search === null ? [] : [registered({ id: "3", name: "Paperlane", status: "ended", endedOn: "2026-10-01" })],
      nextBefore: null,
    }),
  });
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");

  await expect(drawer.getByRole("textbox", { name: /^Name/ })).toHaveValue("Paperlane");
  await expect(page).not.toHaveURL(/vendor=/);
  await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Internal data", exact: true }).click();
  await drawer.getByRole("combobox", { name: /^Processing role/ }).click();
  await page.getByRole("option", { name: "Not a processor", exact: true }).click();
  await drawer.getByRole("button", { name: "Add vendor", exact: true }).click();
  await expect(page).toHaveURL(/vendor=31/);
  expect(writes).toHaveLength(1);
});

test("the catalog's links and certifications are shown as the vendor's own statements, each with its source", async ({ page }) => {
  await openRegister(page);
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");
  const reference = drawer.getByRole("region", { name: /^Paperlane/ });

  const soc2 = reference.getByRole("listitem").filter({ hasText: "SOC 2 Type II" });
  await expect(soc2).toContainText(/stated by the vendor on/i);
  await expect(soc2.locator("time")).toHaveAttribute("datetime", "2026-12-03");
  await expect(soc2.getByRole("link", { name: /^Source/ })).toHaveAttribute("href", "https://trust.paperlane.example/soc2");

  await expect(reference.getByRole("link", { name: /^Trust page/ })).toHaveAttribute("href", paperlane.trustPageUrl!);
  await expect(reference.getByRole("link", { name: /^Security page/ })).toHaveAttribute("href", paperlane.securityPageUrl!);
  await expect(reference.getByRole("link", { name: /^Data processing agreement/ })).toHaveAttribute("href", paperlane.dpaUrl!);
  await expect(reference.getByRole("link", { name: /^Subprocessor list/ })).toHaveAttribute("href", paperlane.subprocessorsUrl!);
  const entity = reference.getByRole("listitem").filter({ hasText: "Paperlane GmbH" });
  await expect(entity.getByRole("link", { name: /^Source/ })).toHaveAttribute("href", /legal\.example/);
});

test("without a catalog the form still adds a vendor by hand, and a catalog that failed to load can be read again", async ({ page }) => {
  let answer: "refused" | "unavailable" | "ok" = "refused";
  const { writes } = await openRegister(page, {
    catalog: (route) => answer === "ok"
      ? route.fulfill({ json: catalogResponse(manager, catalog) })
      : route.fulfill({ status: answer === "refused" ? 403 : 503, json: { error: answer } }),
  });
  let drawer = await openAddDrawer(page);
  await expect(drawer.getByRole("textbox", { name: /^Name/ })).toBeVisible();
  await expect(drawer.getByRole("combobox", { name: /^Start from a catalog vendor/ })).toHaveCount(0);
  await expect(drawer.getByRole("alert")).toHaveCount(0);
  await drawer.getByRole("textbox", { name: /^Name/ }).fill("Paperlane");
  await drawer.getByRole("textbox", { name: /^Service provided/ }).fill("Document signing");
  await drawer.getByRole("textbox", { name: /^Country/ }).fill("Germany");
  await drawer.getByRole("button", { name: "Add vendor", exact: true }).click();
  await expect(page).toHaveURL(/vendor=31/);
  expect(writes).toHaveLength(1);

  // A catalog the server could not read is offered again with Retry; every pick works once it can.
  answer = "unavailable";
  await page.goto("/?view=vendors");
  drawer = await openAddDrawer(page);
  const retry = drawer.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible({ timeout: 20_000 });
  answer = "ok";
  await retry.click();
  await expect(drawer.getByRole("combobox", { name: /^Start from a catalog vendor/ })).toBeVisible();
});

test("when the register cannot be checked nothing is filled in, and the operator may pick again", async ({ page }) => {
  let checking: "failing" | "working" = "failing";
  await openRegister(page);
  await page.route(/\/api\/vendors\?/, (route) => checking === "failing"
    ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fulfill({ json: { access: manager, tiering, vendors: [], total: 0, nextBefore: null } }));
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");
  await expect(drawer.getByRole("textbox", { name: /^Name/ })).toHaveValue("");
  checking = "working";
  await pickVendor(page, drawer, "Paperlane");
  await expect(drawer.getByRole("textbox", { name: /^Name/ })).toHaveValue("Paperlane");
});

test("closing the form after a catalog vendor was picked asks first, and a form where nothing was picked closes at once", async ({ page }) => {
  await openRegister(page);
  const open = async () => openAddDrawer(page);
  await expectUntouchedClosesAtOnce(page, open);
  await expectChangedAsksFirst(page, open,
    async (drawer) => {
      await pickVendor(page, drawer, "Paperlane");
      // The form is filled once the register has answered that the vendor is not on it.
      await expect(drawer.getByRole("textbox", { name: /^Name/ })).toHaveValue("Paperlane");
    },
    (drawer) => expect(drawer.getByRole("textbox", { name: /^Name/ })).toHaveValue("Paperlane"));
});
