import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { vendorMarks } from "../src/ui/marks/manifest";
import { catalogMark, parentName, searchCatalog, vendorMark } from "../src/vendors/catalog";
import { discardDialog, expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { expectBlockedWithReason } from "./support/submitReason";
import { notifications } from "./support/toast";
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

/** Picks a catalog vendor, as an operator would: a vendor picked before is opened for a new search first. */
async function expandCatalogDetails(drawer: Locator) {
  const control = drawer.getByRole("button", { name: /^(View|Hide) catalog details/ });
  await expect(control).toBeVisible();
  const toggle = drawer.getByRole("button", { name: /^View catalog details/ });
  if (await toggle.isVisible()) await toggle.click();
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

/** Holds the register's answers to the duplicate check until `release` is called. */
async function holdRegisterCheck(page: Page) {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route(/\/api\/vendors\?/, async (route) => {
    await held;
    await route.fulfill({ json: { access: manager, tiering, vendors: [], total: 0, nextBefore: null } });
  });
  return () => release();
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

test("the agreement a catalog vendor publishes counts only once the operator uses it: without it approval asks why there is none, with it approval asks nothing", async ({ page }) => {
  const { writes } = await openRegister(page);
  // The register keeps what the form sent and refuses an approval as the server does: personal data with no agreement and no reason.
  let kept: Vendor | null = null;
  const approvals: Written[] = [];
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => {
    const request = route.request();
    if (request.method() !== "POST") return route.fallback();
    const body = request.postDataJSON() as Written;
    writes.push(body);
    kept = registered({
      id: "31", name: "Paperlane", status: "proposed", change: "created", lastReviewedOn: "2026-11-05",
      dataShared: body.dataShared as Vendor["dataShared"], dpaUrl: body.dpaUrl as string | null,
    });
    return route.fulfill({ status: 201, json: { access: manager, vendor: kept } });
  });
  await page.route("**/api/vendors/31", (route) => route.fulfill({
    json: { access: manager, tiering, vendor: kept, reviews: [], revisions: [kept], revisionsNextBefore: null },
  }));
  await page.route("**/api/vendors/31/approval", (route) => {
    const body = route.request().postDataJSON() as Written;
    approvals.push(body);
    if (!kept?.dpaUrl && !body.dpaExemptionReason) return route.fulfill({ status: 400, json: { error: "dpa_reference_required" } });
    return route.fulfill({ status: 201, json: { access: manager, vendor: { ...kept, status: "approved", revision: 2 } } });
  });

  /** Adds Paperlane from the catalog as a vendor that shares personal data, optionally using the catalog's agreement, then opens its approval. */
  async function addAndApprove(useCatalogLink: boolean) {
    await page.goto("/?view=vendors");
    const drawer = await openAddDrawer(page);
    await pickVendor(page, drawer, "Paperlane");
    await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
    await page.getByRole("option", { name: "Personal data", exact: true }).click();
    await drawer.getByRole("combobox", { name: /^Processing role/ }).click();
    await page.getByRole("option", { name: "Processor", exact: true }).click();
    if (useCatalogLink) await drawer.getByRole("button", { name: "Use this link", exact: true }).click();
    await drawer.getByRole("button", { name: "Add vendor", exact: true }).click();
    await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
    await page.getByRole("dialog", { name: "Paperlane", exact: true }).getByRole("button", { name: "Approve", exact: true }).click();
    return page.getByRole("dialog", { name: "Approve vendor", exact: true });
  }

  // The link was offered and not used: no agreement is recorded, so approval asks why there is none and stays shut until it is told.
  const without = await addAndApprove(false);
  expect(writes[0]).toMatchObject({ dpaUrl: null, catalogVendorId: "paperlane" });
  await expect(without.getByRole("textbox", { name: /^Reason there is no data processing agreement/ })).toBeVisible();
  await expectBlockedWithReason(without, without.getByRole("button", { name: "Approve", exact: true }));
  expect(approvals).toHaveLength(0);

  // The operator used the catalog's link: that is their confirmation, so the agreement counts and approval asks for no reason.
  const withLink = await addAndApprove(true);
  expect(writes[1]).toMatchObject({ dpaUrl: "https://paperlane.example/legal/dpa", catalogVendorId: "paperlane" });
  await expect(withLink.getByRole("textbox", { name: /^Reason there is no data processing agreement/ })).toHaveCount(0);
  const approve = withLink.getByRole("button", { name: "Approve", exact: true });
  await expect(approve).toBeEnabled();
  await approve.click();
  await expect(notifications(page).getByText("Paperlane approved.")).toBeVisible();
  expect(approvals).toHaveLength(1);
  expect(approvals[0]).toMatchObject({ dpaExemptionReason: null });
});

test("the country follows the chosen legal entity and updates when switching contracting entities", async ({ page }) => {
  const vendors = [
    ...catalog,
    catalogVendor({ id: "mixedhost", name: "Mixedhost", legalEntities: [legalEntity("Mixedhost LLC", "US"), legalEntity("Mixedhost EMEA", null)] }),
    catalogVendor({ id: "nohost", name: "Nohost" }),
    catalogVendor({ id: "casehost", name: "Casehost", legalEntities: [legalEntity("Casehost LLC", "US"), legalEntity("Casehost Labs", " us ")] }),
  ];
  await openRegister(page, { vendors });
  const drawer = await openAddDrawer(page);
  const country = field(drawer, "Country");

  await pickVendor(page, drawer, "Casehost");
  await expect(field(drawer, "Name")).toHaveValue("Casehost");
  await expect(country).toHaveValue("United States");

  // Multi-country vendors default to the first legal entity and its country, and offer Contracting entity to switch both together.
  await pickVendor(page, drawer, "Ironhost");
  await expect(field(drawer, "Name")).toHaveValue("Ironhost");
  await expect(field(drawer, "Legal entity")).toHaveValue("Ironhost Inc.");
  await expect(country).toHaveValue("United States");
  await drawer.getByRole("combobox", { name: /^Contracting entity/ }).click();
  await page.getByRole("option", { name: /Ironhost Ltd/ }).click();
  await expect(field(drawer, "Legal entity")).toHaveValue("Ironhost Ltd");
  await expect(country).toHaveValue("Ireland");

  // Switching to an entity with no stated country clears Country cleanly.
  await pickVendor(page, drawer, "Mixedhost");
  await expect(country).toHaveValue("United States");
  await drawer.getByRole("combobox", { name: /^Contracting entity/ }).click();
  await page.getByRole("option", { name: /Mixedhost EMEA/ }).click();
  await expect(country).toHaveValue("");

  // A vendor with no legal entities leaves Country empty for the operator.
  await pickVendor(page, drawer, "Nohost");
  await expect(country).toHaveValue("");
  await country.fill("Ireland");
  await expect(country).toHaveValue("Ireland");
});

test("picking a vendor that is already in the register opens that vendor and adds none", async ({ page }) => {
  // The register's search matches part of a name, and its answer comes in pages: the same name decides, in any case and
  // spacing, on any page.
  const { reads, writes } = await openRegister(page, {
    registerPages: (search, before) => {
      if (search === null) return { vendors: [], nextBefore: null };
      return before === null
        ? { vendors: [registered({ id: "5", name: "Paperlane Labs" }), registered({ id: "6", name: "Old Paperlane Archive" })], nextBefore: "4" }
        : { vendors: [registered({ id: "3", name: " PAPERLANE " })], nextBefore: null };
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

test("a vendor already in the register asks before it discards what the operator entered", async ({ page }) => {
  const { writes } = await openRegister(page, {
    registerPages: (search) => ({ vendors: search === null ? [] : [registered({ id: "3", name: "Paperlane" })], nextBefore: null }),
  });
  const drawer = await openAddDrawer(page);
  await field(drawer, "Name").fill("Paper signing");
  await field(drawer, "Contract reference").fill("MSA-2026-14");

  await pickVendor(page, drawer, "Paperlane");
  const discard = discardDialog(page);
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(discard).toBeHidden();
  await expect(drawer).toBeVisible();
  await expect(page).not.toHaveURL(/vendor=/);
  await expect(field(drawer, "Name")).toHaveValue("Paper signing");
  await expect(field(drawer, "Contract reference")).toHaveValue("MSA-2026-14");

  await pickVendor(page, drawer, "Paperlane");
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/vendor=3(?:&|$)/);
  expect(writes).toEqual([]);
});

test("a catalog vendor stays chosen, with its reference, when the next pick is already registered or cannot be checked", async ({ page }) => {
  let ironhost: "registered" | "unreadable" | "new" = "registered";
  await openRegister(page, {
    registerPages: (search) => ({
      vendors: search === "Ironhost" && ironhost === "registered" ? [registered({ id: "7", name: "Ironhost" })] : [],
      nextBefore: null,
    }),
  });
  await page.route(/\/api\/vendors\?/, (route) => ironhost === "unreadable" && new URL(route.request().url()).searchParams.get("search") === "Ironhost"
    ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fallback());
  const drawer = await openAddDrawer(page);
  const reference = (name: string) => drawer.getByRole("region", { name, exact: true });
  const chosen = drawer.getByRole("button", { name: /^Start from a catalog vendor/ });

  await pickVendor(page, drawer, "Paperlane");
  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
  await expandCatalogDetails(drawer);
  await expect(reference("Paperlane")).toBeVisible();
  await field(drawer, "Service provided").fill("Document signing for the sales team");

  // Ironhost is on the register: the operator is asked first, and Keep editing leaves Paperlane as it was.
  await pickVendor(page, drawer, "Ironhost");
  await discardDialog(page).getByRole("button", { name: "Keep editing" }).click();
  await expect(drawer).toBeVisible();
  await expect(chosen).toHaveAccessibleName(/Paperlane/);
  await expect(reference("Paperlane")).toBeVisible();
  await expect(reference("Ironhost")).toHaveCount(0);
  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
  await expect(field(drawer, "Service provided")).toHaveValue("Document signing for the sales team");

  // The register cannot be checked for Ironhost: nothing is filled in, and Paperlane is still chosen.
  ironhost = "unreadable";
  const failed = page.waitForResponse((response) => /\/api\/vendors\?/.test(response.url()) && response.status() === 503);
  await pickVendor(page, drawer, "Ironhost");
  await failed;
  await expect(catalogPicker(drawer)).toHaveAttribute("aria-invalid", "true");
  await expect(chosen).toHaveAccessibleName(/Paperlane/);
  await expect(reference("Paperlane")).toBeVisible();
  await expect(reference("Ironhost")).toHaveCount(0);
  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
  await expect(field(drawer, "Service provided")).toHaveValue("Document signing for the sales team");

  // A pick that passes the check takes Paperlane's place.
  ironhost = "new";
  await pickVendor(page, drawer, "Ironhost");
  await expect(field(drawer, "Name")).toHaveValue("Ironhost");
  await expect(chosen).toHaveAccessibleName(/Ironhost/);
  await expect(reference("Ironhost")).toBeVisible();
  await expect(reference("Paperlane")).toHaveCount(0);
  await expect(catalogPicker(drawer)).not.toHaveAttribute("aria-invalid", "true");
});

test("while the register is checked for the picked vendor, nothing can be typed or saved", async ({ page }) => {
  const { writes } = await openRegister(page);
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });
  // A form typed by hand can be saved once its required answers are given.
  await field(drawer, "Name").fill("Hand typed");
  await field(drawer, "Service provided").fill("Typed by hand");
  await answerOwnUse(page, drawer);
  await field(drawer, "Country").fill("Germany");
  await expect(add).toBeEnabled();

  const release = await holdRegisterCheck(page);
  await pickVendor(page, drawer, "Paperlane");
  await expect(add).toBeDisabled();
  await expect(field(drawer, "Name")).toBeDisabled();
  await expect(field(drawer, "Country")).toBeDisabled();
  await add.click({ force: true });
  expect(writes).toEqual([]);

  release();
  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
  await expect(field(drawer, "Name")).toBeEnabled();
  expect(writes).toEqual([]);
});

test("a session that ended or a refusal during the register check goes to sign-in or the refusal, not the field", async ({ page }) => {
  const cases = [
    { status: 401, error: "sign_in_required", ends: () => page.getByRole("heading", { name: "Sign in to view vendors" }) },
    { status: 403, error: "role_not_allowed", ends: () => page.getByRole("alert").filter({ hasText: "View unavailable" }) },
  ];
  for (const { status, error, ends } of cases) {
    await page.unrouteAll();
    await openRegister(page);
    await page.route(/\/api\/vendors\?/, (route) => route.fulfill({ status, json: { error } }));
    const drawer = await openAddDrawer(page);
    await pickVendor(page, drawer, "Paperlane");
    await expect(ends(), String(status)).toBeVisible();
    await expect(drawer, String(status)).toBeHidden();
  }
});

test("the catalog's certifications are the vendor's own statements, each with its named source, apart from the form", async ({ page }) => {
  await openRegister(page);
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");
  await expect(drawer.getByRole("button", { name: /^View catalog details/ })).toBeVisible();
  await expandCatalogDetails(drawer);
  const reference = drawer.getByRole("region", { name: "Paperlane", exact: true });

  const soc2 = reference.getByRole("listitem").filter({ hasText: "SOC 2 Type II" });
  await expect(soc2).toContainText(/stated by the vendor on/i);
  await expect(soc2.locator("time")).toHaveAttribute("datetime", "2026-12-03");
  // Each source link names what it is the source of, and still says it opens a new tab.
  await expect(reference.getByRole("link", { name: /^Source of SOC 2 Type II\s*\(opens in new tab\)$/ }))
    .toHaveAttribute("href", "https://trust.paperlane.example/soc2");
  await expect(reference.getByRole("link", { name: /^Source of ISO 27001, Signing platform/ }))
    .toHaveAttribute("href", "https://trust.paperlane.example/iso");
  // The legal entity and the five links are the form's; one legal entity needs no list beside it.
  for (const name of [/^Trust page/, /^Security page/, /^Data processing agreement/, /^Subprocessor list/, /^Website/]) {
    await expect(reference.getByRole("link", { name })).toHaveCount(0);
  }
  await expect(reference.getByRole("region", { name: "Legal entities" })).toHaveCount(0);

  await pickVendor(page, drawer, "Ironhost");
  const entities = drawer.getByRole("region", { name: "Ironhost", exact: true }).getByRole("region", { name: "Legal entities" });
  await expect(entities.getByRole("listitem")).toHaveCount(2);
  await expect(entities.getByRole("link", { name: /^Source of Ironhost Ltd/ })).toHaveAttribute("href", /legal\.example\/Ironhost%20Ltd/);
  await expect(field(drawer, "Legal entity")).toHaveValue("Ironhost Inc.");
});

test("a catalog link that is not https is neither filled in nor offered", async ({ page }) => {
  const plainhost = catalogVendor({
    id: "plainhost", name: "Plainhost", website: "http://plainhost.example", dpaUrl: "http://plainhost.example/legal/dpa",
    trustPageUrl: "https://someone:secret@plainhost.example/trust", securityPageUrl: "data:text/html,<p>trust</p>",
    legalEntities: [{ ...legalEntity("Plainhost Ltd", "GB"), sourceUrl: "javascript:alert(1)" }, legalEntity("Plainhost Inc.", "GB")],
    certifications: [statedCertification("SOC 2 Type II", "http://plainhost.example/soc2", "2026-12-03")],
  });
  await openRegister(page, { vendors: [plainhost] });
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Plainhost");
  await expect(field(drawer, "Name")).toHaveValue("Plainhost");
  await expect(field(drawer, "Website")).toHaveValue("");
  await expect(field(drawer, "Trust page")).toHaveValue("");
  await expect(field(drawer, "Security page")).toHaveValue("");
  await expect(field(drawer, "Data processing agreement link")).toHaveValue("");
  await expect(drawer.getByRole("button", { name: "Use this link", exact: true })).toHaveCount(0);
  await expandCatalogDetails(drawer);
  const reference = drawer.getByRole("region", { name: "Plainhost", exact: true });
  await expect(reference.getByRole("listitem").filter({ hasText: "SOC 2 Type II" })).toBeVisible();
  await expect(reference.getByRole("link")).toHaveCount(1);
});

test("a link the operator types is validated on blur or submit and clears immediately once valid", async ({ page }) => {
  const { writes } = await openRegister(page);
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });
  await field(drawer, "Name").fill("Hand typed");
  await field(drawer, "Service provided").fill("Typed by hand");
  await answerOwnUse(page, drawer);
  await field(drawer, "Country").fill("Germany");

  const website = field(drawer, "Website");
  // Typing an incomplete or non-https address does not show an error while the field is focused.
  await website.focus();
  await website.fill("https://");
  await expect(website).not.toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeEnabled();

  // Submitting before blur validates the URL, marks it invalid, and does not post.
  await website.fill("http://handtyped.example");
  await expect(website).not.toHaveAttribute("aria-invalid", "true");
  await website.press("Enter");
  await expect(website).toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeDisabled();
  expect(writes).toHaveLength(0);

  // Fixing the link clears the error immediately without waiting for another blur.
  await website.fill("https://handtyped.example");
  await expect(website).not.toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeEnabled();

  // Blurring an invalid link also surfaces the error and disables saving until corrected.
  await website.fill("http://handtyped.example");
  await expect(website).not.toHaveAttribute("aria-invalid", "true");
  await website.blur();
  await expect(website).toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeDisabled();

  await website.fill("https://handtyped.example");
  await expect(website).not.toHaveAttribute("aria-invalid", "true");
  await add.click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes[0]).toMatchObject({ website: "https://handtyped.example", trustPageUrl: null, securityPageUrl: null, legalEntity: null });
});

test("a link written without https:// and a host is refused in each link field before the vendor saves", async ({ page }) => {
  const { writes } = await openRegister(page);
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });
  await field(drawer, "Name").fill("Hand typed");
  await field(drawer, "Service provided").fill("Typed by hand");
  await answerOwnUse(page, drawer);
  await field(drawer, "Country").fill("Germany");
  // Each of these is an https address to the URL parser, and a browser shows it as a page of the app the link is on.
  const refused = [
    "https:handtyped.example", "https:/settings", "https:\\settings", "https:\\\\handtyped.example",
    "https:///handtyped.example", "https://@handtyped.example", "https://:@handtyped.example",
  ];
  const website = field(drawer, "Website");
  for (const link of refused) {
    await website.fill(link);
    await website.blur();
    await expect(website, link).toHaveAttribute("aria-invalid", "true");
    await expect(add, link).toBeDisabled();
  }
  await website.fill("");
  for (const name of ["Trust page", "Security page", "Data processing agreement link", "Subprocessor list"]) {
    const linkInput = field(drawer, name);
    await linkInput.fill("https:handtyped.example");
    await expect(linkInput, `${name} while typing`).not.toHaveAttribute("aria-invalid", "true");
    await linkInput.blur();
    await expect(linkInput, name).toHaveAttribute("aria-invalid", "true");
    await expect(add, name).toBeDisabled();
    await linkInput.fill("");
    await expect(linkInput, `${name} cleared`).not.toHaveAttribute("aria-invalid", "true");
  }
  // A path, a query or a fragment may hold an "@"; only the part before them is the host.
  await website.fill("HTTPS://handtyped.example/team@work?mail=a@b#c@d");
  await expect(website).not.toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeEnabled();
  await add.click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes[0]).toMatchObject({ website: "HTTPS://handtyped.example/team@work?mail=a@b#c@d" });
});

test("a link or a legal entity longer than the register keeps, or a link with a control character, is refused before the vendor saves", async ({ page }) => {
  const { writes } = await openRegister(page);
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });
  await field(drawer, "Name").fill("Hand typed");
  await field(drawer, "Service provided").fill("Typed by hand");
  await answerOwnUse(page, drawer);
  await field(drawer, "Country").fill("Germany");
  const prefix = "https://handtyped.example/";
  const website = field(drawer, "Website");
  const legalEntity = field(drawer, "Legal entity");

  await website.fill(`${prefix}${"a".repeat(2000 - prefix.length + 1)}`);
  await website.blur();
  await expect(website).toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeDisabled();
  await website.fill(`${prefix}a\u0007b`);
  await website.blur();
  await expect(website).toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeDisabled();
  const longest = `${prefix}${"a".repeat(2000 - prefix.length)}`;
  await website.fill(longest);
  await expect(website).not.toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeEnabled();

  await legalEntity.fill("a".repeat(161));
  await expect(legalEntity).toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeDisabled();
  await legalEntity.fill("a".repeat(160));
  await expect(legalEntity).not.toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeEnabled();
  await add.click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes[0]).toMatchObject({ website: longest, legalEntity: "a".repeat(160) });
});

test("a link that is only too long is named as too long where the drawer says why it cannot save", async ({ page }) => {
  await openRegister(page);
  const drawer = await openAddDrawer(page);
  await field(drawer, "Name").fill("Hand typed");
  await field(drawer, "Service provided").fill("Typed by hand");
  await answerOwnUse(page, drawer);
  await field(drawer, "Country").fill("Germany");
  const prefix = "https://handtyped.example/";
  const website = field(drawer, "Website");
  const tooLong = drawer.getByRole("status").filter({ hasText: /2,000 characters/ });
  const notHttps = drawer.getByRole("status").filter({ hasText: /https address/ });

  // An https address that is only too long: the reason names the limit, not the kind of address.
  await website.fill(`${prefix}${"a".repeat(2000 - prefix.length + 1)}`);
  await website.blur();
  await expect(tooLong).toBeVisible();
  await expect(notHttps).toHaveCount(0);
  // An address that is not https keeps its own reason.
  await website.fill("http://handtyped.example");
  await website.blur();
  await expect(notHttps).toBeVisible();
  await expect(tooLong).toHaveCount(0);
  await website.fill("");
  await expect(drawer.getByRole("button", { name: "Add vendor", exact: true })).toBeEnabled();
});

test("the vendor record shows the legal entity and the links it was saved with", async ({ page }) => {
  const saved = registered({
    id: "40", name: "Paperlane", legalEntity: "Paperlane GmbH", website: "https://paperlane.example",
    trustPageUrl: "https://trust.paperlane.example/", dpaUrl: null, subprocessorsUrl: "https://paperlane.example/legal/subprocessors",
  });
  await openRegister(page, { records: [saved] });
  await page.goto("/?view=vendors&vendor=40&tab=details");
  await expect(page.getByRole("heading", { name: "Paperlane", exact: true, level: 1 })).toBeVisible();
  await expect(page.getByText("Paperlane GmbH", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: /^Website/ })).toHaveAttribute("href", "https://paperlane.example");
  await expect(page.getByRole("link", { name: /^Trust page/ })).toHaveAttribute("href", "https://trust.paperlane.example/");
  await expect(page.getByRole("link", { name: /^Subprocessor list/ })).toHaveAttribute("href", "https://paperlane.example/legal/subprocessors");
  await expect(page.getByRole("link", { name: /^Data processing agreement/ })).toHaveCount(0);
});

test("the vendor record offers only the links that are https addresses", async ({ page }) => {
  const saved = registered({
    id: "41", name: "Paperlane", website: "https://paperlane.example", trustPageUrl: "http://trust.paperlane.example/",
    dpaUrl: "https:paperlane.example/legal/dpa", subprocessorsUrl: "data:image/svg+xml,<svg/>",
  });
  const unsafe = registered({
    id: "42", name: "Ironhost", website: "http://ironhost.example", trustPageUrl: "https://someone:secret@ironhost.example/trust",
  });
  await openRegister(page, { records: [saved, unsafe] });
  await page.goto("/?view=vendors&vendor=41&tab=details");
  await expect(page.getByRole("heading", { name: "Paperlane", exact: true, level: 1 })).toBeVisible();
  const links = page.getByRole("region", { name: "Links", exact: true });
  await expect(links.getByRole("link")).toHaveCount(1);
  await expect(links.getByRole("link", { name: /^Website/ })).toHaveAttribute("href", "https://paperlane.example");

  await page.goto("/?view=vendors&vendor=42&tab=details");
  await expect(page.getByRole("heading", { name: "Ironhost", exact: true, level: 1 })).toBeVisible();
  await expect(links).toBeVisible();
  await expect(links.getByRole("link")).toHaveCount(0);
});

test("the history shows the legal entity and each link a revision changed under its own name", async ({ page }) => {
  const first = registered({
    id: "43", name: "Paperlane", status: "proposed", revision: 1, change: "created", legalEntity: "Paperlane GmbH",
    website: "https://paperlane.example", revisedAt: "2026-11-02T09:05:00Z",
  });
  const second = registered({
    ...first, revision: 2, change: "edited", legalEntity: "Paperlane Inc.", website: "https://paperlane.example/de",
    trustPageUrl: "https://trust.paperlane.example/", dpaUrl: "https://paperlane.example/legal/dpa",
    subprocessorsUrl: "https://paperlane.example/legal/subprocessors", revisedAt: "2026-11-03T09:05:00Z",
  });
  await openRegister(page);
  await page.route("**/api/vendors/43", (route) => route.fulfill({
    json: { access: manager, tiering, vendor: second, reviews: [], revisions: [second, first], revisionsNextBefore: null },
  }));
  await page.goto("/?view=vendors&vendor=43&tab=history");
  const revisions = page.getByRole("list", { name: "Revisions" }).getByRole("listitem");
  const edited = revisions.filter({ hasText: "Revision 2" });
  const created = revisions.filter({ hasText: "Revision 1" });
  await expect(edited).toBeVisible();

  // Revision 2 changed all five: each shows under its own name, the old value beside the new one.
  for (const name of ["Legal entity", "Website", "Trust page", "Data processing agreement link", "Subprocessor list"]) {
    await expect(edited.getByText(name, { exact: true }), name).toHaveCount(1);
  }
  // The agreement the vendor holds is another fact, and it did not change.
  await expect(edited.getByText("Data processing agreement", { exact: true })).toHaveCount(0);
  await expect(edited.getByText("Paperlane GmbH")).toBeVisible();
  await expect(edited.getByText("Paperlane Inc.")).toBeVisible();
  await expect(edited.getByText("https://paperlane.example/legal/dpa")).toBeVisible();
  await expect(edited.getByText("https://paperlane.example/de")).toBeVisible();

  // The first revision lists, in full, only what it holds.
  await created.getByRole("button", { name: "Show full revision" }).click();
  await expect(created.getByText("Legal entity", { exact: true })).toHaveCount(1);
  await expect(created.getByText("Website", { exact: true })).toHaveCount(1);
  await expect(created.getByText("Trust page", { exact: true })).toHaveCount(0);
  await expect(created.getByText("Data processing agreement link", { exact: true })).toHaveCount(0);
});

test("a long web address in the history wraps inside its revision at every width", { tag: "@narrow" }, async ({ page }) => {
  const address = `https://trust.paperlane.example/legal/data-processing-addendum/${"7f3a9c2e1b4d4f6a".repeat(4)}/document?download=${"7f3a9c2e1b4d4f6a".repeat(2)}`;
  const first = registered({
    id: "44", name: "Paperlane", status: "proposed", revision: 1, change: "created", dpaUrl: "https://paperlane.example/legal/dpa",
    revisedAt: "2026-11-02T09:05:00Z",
  });
  const second = registered({ ...first, revision: 2, change: "edited", dpaUrl: address, revisedAt: "2026-11-03T09:05:00Z" });
  await openRegister(page);
  await page.route("**/api/vendors/44", (route) => route.fulfill({
    json: { access: manager, tiering, vendor: second, reviews: [], revisions: [second, first], revisionsNextBefore: null },
  }));
  await page.goto("/?view=vendors&vendor=44&tab=history");
  const edited = page.getByRole("list", { name: "Revisions" }).getByRole("listitem").filter({ hasText: "Revision 2" });
  await expect(edited.getByText(address)).toBeVisible();
  // Nothing in the revision is wider than the box that holds it, so no part of the address is cut off.
  const widerThanItsBox = await edited.evaluate((revision) => [revision, ...revision.querySelectorAll("*")]
    .some((element) => element.scrollWidth > element.clientWidth + 1));
  expect(widerThanItsBox).toBe(false);
});

test("a vendor's parent company is named whether or not it is a catalog vendor itself", async ({ page }) => {
  const vendors = [
    catalogVendor({ id: "workhub", name: "Workhub" }),
    catalogVendor({ id: "chathub", name: "Chathub", parent: "workhub" }),
    catalogVendor({ id: "codehub", name: "Codehub", parent: "microsoft" }),
  ];
  await openRegister(page, { vendors });
  const drawer = await openAddDrawer(page);
  for (const [name, parent] of [["Chathub", "Workhub"], ["Codehub", "Microsoft"]] as const) {
    await pickVendor(page, drawer, name);
    await expandCatalogDetails(drawer);
    await expect(drawer.getByRole("region", { name, exact: true }).getByText(parent, { exact: true }), name).toBeVisible();
  }
});

test("every parent company in the shipped catalog has a name", () => {
  const file = join(fileURLToPath(new URL("..", import.meta.url)), "../api/vendor-catalog/vendor-catalog.json");
  const shipped = (JSON.parse(readFileSync(file, "utf8")) as { vendors: CatalogVendor[] }).vendors;
  const unnamed = shipped.filter((vendor) => vendor.parent && !parentName(vendor.parent, shipped)).map((vendor) => vendor.id);
  expect(unnamed).toEqual([]);
});

test("the catalog search lists names that start with it first, then names that contain it, then services and categories", () => {
  const vendors = [
    catalogVendor({ id: "zapsign", name: "Zapsign", service: "Signatures" }),
    catalogVendor({ id: "cosign", name: "Cosign", service: "Signatures" }),
    catalogVendor({ id: "signly", name: "Signly", service: "Signatures" }),
    catalogVendor({ id: "inkwell", name: "Inkwell", service: "Electronic signing" }),
    catalogVendor({ id: "atlas", name: "Atlas", service: "Hosting" }),
  ];
  expect(searchCatalog(vendors, " SIGN ").map((vendor) => vendor.name)).toEqual(["Signly", "Cosign", "Zapsign", "Inkwell"]);
  expect(searchCatalog(vendors, "").map((vendor) => vendor.name)).toEqual(["Atlas", "Cosign", "Inkwell", "Signly", "Zapsign"]);
  expect(searchCatalog(vendors, "nothing like it")).toEqual([]);
  // Category-label matches sit in the describes group behind name matches, ordered alphabetically with service matches.
  const monitoring = [
    catalogVendor({ id: "zephyr", name: "Zephyr", service: "Log aggregation", category: "monitoring-and-incident" }),
    catalogVendor({ id: "cloud-monitoring", name: "CloudMonitoring", service: "Dashboards", category: "cloud-infrastructure" }),
    catalogVendor({ id: "monitoring-hub", name: "MonitoringHub", service: "Dashboards", category: "cloud-infrastructure" }),
    catalogVendor({ id: "beacon", name: "Beacon", service: "Alert routing", category: "monitoring-and-incident" }),
    catalogVendor({ id: "metric-service", name: "MetricService", service: "Real-time monitoring for jobs", category: "cloud-infrastructure" }),
    catalogVendor({ id: "atlas-host", name: "Atlas", service: "Hosting", category: "cloud-infrastructure" }),
  ];
  expect(searchCatalog(monitoring, "monitoring").map((vendor) => vendor.name)).toEqual([
    "MonitoringHub",
    "CloudMonitoring",
    "Beacon",
    "MetricService",
    "Zephyr",
  ]);
  // A category this console does not know yet is not a reason for the search to fail.
  const unknown = catalogVendor({ id: "newhost", name: "Newhost", category: "quantum-hosting" as CatalogVendor["category"] });
  expect(searchCatalog([unknown], "nothing like it")).toEqual([]);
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

  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
  await expect(page).not.toHaveURL(/vendor=/);
  await answerOwnUse(page, drawer);
  await drawer.getByRole("button", { name: "Add vendor", exact: true }).click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);
});

test("clearing the picked vendor removes its catalog reference and keeps what the form holds", async ({ page }) => {
  await openRegister(page);
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");
  await expandCatalogDetails(drawer);
  await expect(drawer.getByRole("region", { name: "Paperlane", exact: true })).toBeVisible();
  // The catalog picker comes before the owner's, so its clear button is the first.
  await drawer.getByRole("button", { name: "Clear selection" }).first().click();
  await expect(catalogPicker(drawer)).toHaveValue("");
  await expect(drawer.getByRole("region", { name: "Paperlane", exact: true })).toHaveCount(0);
  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
});

test("a refusal of the catalog read ends in the shared refusal, not in a form without the picker", async ({ page }) => {
  await openRegister(page, { catalog: (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }) });
  const refusal = page.getByRole("alert").filter({ hasText: "View unavailable" });
  await expect(refusal).toHaveCount(0);
  await page.getByRole("button", { name: "Add vendor", exact: true }).first().click();
  await expect(refusal).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Add vendor", exact: true })).toBeHidden();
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

test("when the register cannot be checked nothing is filled in, the picker says so, and the operator may pick again", async ({ page }) => {
  let checking: "failing" | "working" = "failing";
  await openRegister(page);
  await page.route(/\/api\/vendors\?/, (route) => checking === "failing"
    ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fulfill({ json: { access: manager, tiering, vendors: [], total: 0, nextBefore: null } }));
  const drawer = await openAddDrawer(page);
  const failed = page.waitForResponse((response) => /\/api\/vendors\?/.test(response.url()) && response.status() === 503);
  await pickVendor(page, drawer, "Paperlane");
  await failed;
  const picker = catalogPicker(drawer);
  await expect(picker).toHaveAttribute("aria-invalid", "true");
  await expect(picker).not.toHaveAccessibleDescription("");
  await expect(picker).toBeEnabled();
  for (const name of ["Name", "Service provided", "Country", "Legal entity", "Website"]) {
    await expect(field(drawer, name), name).toHaveValue("");
  }
  await expect(drawer.getByRole("region", { name: "Paperlane", exact: true })).toHaveCount(0);

  checking = "working";
  await pickVendor(page, drawer, "Paperlane");
  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
  await expect(picker).not.toHaveAttribute("aria-invalid", "true");
});

test("a register that answers with a page cursor it gave before ends the check instead of reading forever", async ({ page }) => {
  const { reads } = await openRegister(page, {
    registerPages: (search) => ({ vendors: [], nextBefore: search === null ? null : "4" }),
  });
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");
  await expect(catalogPicker(drawer)).toHaveAttribute("aria-invalid", "true");
  await expect(field(drawer, "Name")).toHaveValue("");
  expect(reads.filter(({ search }) => search !== null)).toEqual([
    { search: "Paperlane", before: null },
    { search: "Paperlane", before: "4" },
  ]);
});

test("a member without program management cannot open the vendors view and never reads the catalog", async ({ page }) => {
  const controlOwner: WorkspaceAccess = {
    workspaceId: "vendor-fixture", memberId: "omar", role: "operator", presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const requested: string[] = [];
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: controlOwner }));
  await page.route(/\/api\/vendors/, (route) => {
    requested.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 403, json: { error: "capability_required" } });
  });
  await page.goto("/?view=vendors");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add vendor" })).toHaveCount(0);
  expect(requested).toEqual([]);
});

test("closing the form after a catalog vendor was picked asks first, and a form where nothing was picked closes at once", async ({ page }) => {
  await openRegister(page);
  const open = async () => openAddDrawer(page);
  await expectUntouchedClosesAtOnce(page, open);
  await expectChangedAsksFirst(page, open,
    async (drawer) => {
      await pickVendor(page, drawer, "Paperlane");
      // The form is filled once the register has answered that the vendor is not on it.
      await expect(field(drawer, "Name")).toHaveValue("Paperlane");
    },
    (drawer) => expect(field(drawer, "Name")).toHaveValue("Paperlane"));
});

test("picking a catalog vendor prefills a distinct security page, omits it when equal to trust page, and saves it", async ({ page }) => {
  const samepage = catalogVendor({
    id: "samepage",
    name: "Samepage",
    trustPageUrl: "https://trust.samepage.example/security",
    securityPageUrl: "https://trust.samepage.example/security",
    legalEntities: [legalEntity("Samepage Inc.", "US")],
  });
  const normpage = catalogVendor({
    id: "normpage",
    name: "Normpage",
    trustPageUrl: "https://trust.normpage.example/security/",
    securityPageUrl: "https://TRUST.normpage.example/security",
    legalEntities: [legalEntity("Normpage Inc.", "US")],
  });
  const securityonly = catalogVendor({
    id: "securityonly",
    name: "Securityonly",
    trustPageUrl: null,
    securityPageUrl: "https://docs.securityonly.example/security",
    legalEntities: [legalEntity("Securityonly Inc.", "US")],
  });
  const { writes } = await openRegister(page, { vendors: [paperlane, samepage, normpage, securityonly] });
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });

  await pickVendor(page, drawer, "Paperlane");
  await expect(field(drawer, "Trust page")).toHaveValue("https://trust.paperlane.example/");
  await expect(field(drawer, "Security page")).toHaveValue("https://paperlane.example/security");
  // Security page is now a saved form field, so the catalog reference does not repeat it.
  await expandCatalogDetails(drawer);
  const reference = drawer.getByRole("region", { name: "Paperlane", exact: true });
  await expect(reference).toBeVisible();
  await expect(reference.getByRole("link", { name: /^Security page/ })).toHaveCount(0);

  await pickVendor(page, drawer, "Samepage");
  await expect(field(drawer, "Trust page")).toHaveValue("https://trust.samepage.example/security");
  await expect(field(drawer, "Security page")).toHaveValue("");

  await pickVendor(page, drawer, "Normpage");
  await expect(field(drawer, "Trust page")).toHaveValue("https://trust.normpage.example/security/");
  await expect(field(drawer, "Security page")).toHaveValue("");

  await pickVendor(page, drawer, "Securityonly");
  await expect(field(drawer, "Trust page")).toHaveValue("");
  await expect(field(drawer, "Security page")).toHaveValue("https://docs.securityonly.example/security");

  await answerOwnUse(page, drawer);
  await field(drawer, "Security page").fill("http://docs.securityonly.example/security");
  await expect(field(drawer, "Security page")).not.toHaveAttribute("aria-invalid", "true");
  await field(drawer, "Security page").blur();
  await expect(field(drawer, "Security page")).toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeDisabled();

  await field(drawer, "Security page").fill("https://docs.securityonly.example/security");
  await expect(field(drawer, "Security page")).not.toHaveAttribute("aria-invalid", "true");
  await expect(add).toBeEnabled();
  await add.click();

  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    name: "Securityonly",
    trustPageUrl: null,
    securityPageUrl: "https://docs.securityonly.example/security",
    catalogVendorId: "securityonly",
  });
});

test("the vendor record, edit form, and history show and update the security page link", async ({ page }) => {
  let current = registered({
    id: "45", name: "Paperlane", status: "proposed", revision: 1, change: "created",
    website: "https://paperlane.example", trustPageUrl: "https://trust.paperlane.example/",
    securityPageUrl: "https://paperlane.example/security", revisedAt: "2026-11-02T09:05:00Z",
  });
  const revisions: Vendor[] = [current];
  const unsafeSecurity = registered({
    id: "46", name: "Badsec", securityPageUrl: "http://badsec.example/security",
  });
  const edits: Written[] = [];
  await openRegister(page, { records: [unsafeSecurity] });
  await page.route("**/api/vendors/45", (route) =>
    route.fulfill({ json: { access: manager, tiering, vendor: current, reviews: [], revisions, revisionsNextBefore: null } }));
  await page.route("**/api/vendors/45/revisions", (route) => {
    const body = route.request().postDataJSON() as Written;
    edits.push(body);
    current = registered({
      ...current,
      revision: 2,
      change: "edited",
      securityPageUrl: typeof body.securityPageUrl === "string" ? body.securityPageUrl : null,
      revisedAt: "2026-11-03T09:05:00Z",
    });
    revisions.unshift(current);
    return route.fulfill({ status: 201, json: { access: manager, vendor: current } });
  });

  await page.goto("/?view=vendors&vendor=45&tab=details");
  const links = page.getByRole("region", { name: "Links", exact: true });
  await expect(links.getByRole("link", { name: /^Security page/ })).toHaveAttribute("href", "https://paperlane.example/security");

  await page.getByRole("button", { name: "More actions for Paperlane" }).click();
  await page.getByRole("menuitem", { name: "Edit details" }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit vendor", exact: true });
  await expect(field(editDrawer, "Security page")).toHaveValue("https://paperlane.example/security");
  await field(editDrawer, "Security page").fill("https://docs.paperlane.example/security");
  await editDrawer.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(editDrawer).toBeHidden();

  expect(edits).toHaveLength(1);
  expect(edits[0]).toMatchObject({ securityPageUrl: "https://docs.paperlane.example/security" });
  expect(edits[0]).not.toHaveProperty("catalogVendorId");
  await expect(links.getByRole("link", { name: /^Security page/ })).toHaveAttribute("href", "https://docs.paperlane.example/security");

  await page.goto("/?view=vendors&vendor=45&tab=history");
  const edited = page.getByRole("list", { name: "Revisions" }).getByRole("listitem").filter({ hasText: "Revision 2" });
  await expect(edited.getByText("Security page", { exact: true })).toHaveCount(1);
  await expect(edited.getByText("https://paperlane.example/security")).toBeVisible();
  await expect(edited.getByText("https://docs.paperlane.example/security")).toBeVisible();

  await page.goto("/?view=vendors&vendor=46&tab=details");
  await expect(page.getByRole("heading", { name: "Badsec", exact: true, level: 1 })).toBeVisible();
  await expect(links).toBeVisible();
  await expect(links.getByRole("link", { name: /^Security page/ })).toHaveCount(0);
});

test("picking a catalog vendor that was renamed in the register opens the existing record via catalogVendorId", async ({ page }) => {
  const renamed = registered({
    id: "14", name: "Paperlane EU (renamed)", catalogVendorId: "paperlane", status: "in_use",
  });
  const { reads, catalogReads, writes } = await openRegister(page, {
    records: [renamed],
    registerPages: (_search, _before, catalogVendorId) => ({
      vendors: catalogVendorId === "paperlane" ? [renamed] : [],
      nextBefore: null,
    }),
  });
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");

  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/vendor=14(?:&|$)/);
  await expect(page.getByRole("heading", { name: "Paperlane EU (renamed)", exact: true, level: 1 })).toBeVisible();
  await expect(notifications(page).getByText(/Paperlane EU \(renamed\)/)).toBeVisible();
  expect(catalogReads).toEqual([{ catalogVendorId: "paperlane", before: null }]);
  expect(reads.filter(({ search }) => search !== null)).toEqual([]);
  expect(writes).toEqual([]);

  // With unsaved input in the drawer, picking the renamed vendor asks before discarding changes.
  await page.goto("/?view=vendors");
  const dirtyDrawer = await openAddDrawer(page);
  await field(dirtyDrawer, "Name").fill("Draft vendor");
  await pickVendor(page, dirtyDrawer, "Paperlane");
  const discard = discardDialog(page);
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(discard).toBeHidden();
  await expect(dirtyDrawer).toBeVisible();
  await expect(field(dirtyDrawer, "Name")).toHaveValue("Draft vendor");
  await pickVendor(page, dirtyDrawer, "Paperlane");
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(dirtyDrawer).toBeHidden();
  await expect(page).toHaveURL(/vendor=14(?:&|$)/);
  expect(writes).toEqual([]);
});

test("an offboarded catalog vendor can be added again while a legacy vendor without catalogVendorId matches by exact name", async ({ page }) => {
  const ended = registered({
    id: "15", name: "Paperlane EU", catalogVendorId: "paperlane", status: "ended", endedOn: "2026-10-01",
  });
  const legacy = registered({
    id: "16", name: "Ironhost", catalogVendorId: null, status: "in_use",
  });
  const { reads, catalogReads, writes } = await openRegister(page, {
    records: [ended, legacy],
    registerPages: (search, _before, catalogVendorId) => {
      if (catalogVendorId === "paperlane") return { vendors: [ended], nextBefore: null };
      if (catalogVendorId === "ironhost") return { vendors: [], nextBefore: null };
      if (search === "Ironhost") return { vendors: [legacy], nextBefore: null };
      return { vendors: [], nextBefore: null };
    },
  });

  // Offboarded vendor with matching catalogVendorId does not block re-adding (even if renamed before save).
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");
  await expect(drawer).toBeVisible();
  await expect(page).not.toHaveURL(/vendor=/);
  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
  await field(drawer, "Name").fill("Paperlane Global");
  await answerOwnUse(page, drawer);
  await drawer.getByRole("button", { name: "Add vendor", exact: true }).click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ name: "Paperlane Global", catalogVendorId: "paperlane" });

  // Legacy active vendor with catalogVendorId: null still matches via exact-name fallback.
  await page.goto("/?view=vendors");
  const secondDrawer = await openAddDrawer(page);
  await pickVendor(page, secondDrawer, "Ironhost");
  await expect(secondDrawer).toBeHidden();
  await expect(page).toHaveURL(/vendor=16(?:&|$)/);
  await expect(page.getByRole("heading", { name: "Ironhost", exact: true, level: 1 })).toBeVisible();
  expect(catalogReads).toContainEqual({ catalogVendorId: "ironhost", before: null });
  expect(reads).toContainEqual({ search: "Ironhost", before: null });

  // Clearing the catalog picker detaches catalogVendorId on save.
  await page.goto("/?view=vendors");
  const thirdDrawer = await openAddDrawer(page);
  await pickVendor(page, thirdDrawer, "Paperlane");
  await expect(field(thirdDrawer, "Name")).toHaveValue("Paperlane");
  await thirdDrawer.getByRole("button", { name: "Clear selection" }).first().click();
  await answerOwnUse(page, thirdDrawer);
  await thirdDrawer.getByRole("button", { name: "Add vendor", exact: true }).click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toMatchObject({ name: "Paperlane", catalogVendorId: null });
});

test("a renamed vendor linked to another catalogVendorId does not block adding a catalog vendor with that name", async ({ page }) => {
  const microsoftAzure = catalogVendor({
    id: "microsoft-azure",
    name: "Microsoft Azure",
    service: "Cloud computing platform",
    category: "cloud-infrastructure",
    legalEntities: [legalEntity("Microsoft Corporation", "US")],
  });
  const azureDevOps = catalogVendor({
    id: "azure-devops",
    name: "Azure DevOps",
    service: "Source control, pipelines, and work tracking",
    category: "developer-and-code",
    legalEntities: [legalEntity("Microsoft Corporation", "US")],
  });
  const renamedAzure = registered({
    id: "17",
    name: "Azure DevOps",
    catalogVendorId: "microsoft-azure",
    status: "in_use",
  });
  const legacyIronhost = registered({
    id: "18",
    name: "Ironhost",
    catalogVendorId: null,
    status: "in_use",
  });
  const { reads, catalogReads, writes } = await openRegister(page, {
    vendors: [microsoftAzure, azureDevOps, ironhost],
    records: [renamedAzure, legacyIronhost],
    registerPages: (search, _before, catalogVendorId) => {
      if (catalogVendorId === "microsoft-azure") return { vendors: [renamedAzure], nextBefore: null };
      if (catalogVendorId === "azure-devops" || catalogVendorId === "ironhost") return { vendors: [], nextBefore: null };
      if (search === "Azure DevOps") return { vendors: [renamedAzure], nextBefore: null };
      if (search === "Ironhost") return { vendors: [legacyIronhost], nextBefore: null };
      return { vendors: [], nextBefore: null };
    },
  });

  // An active vendor linked to microsoft-azure and renamed to "Azure DevOps" must not hijack picking azure-devops.
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Azure DevOps");
  await expect(field(drawer, "Name")).toHaveValue("Azure DevOps");
  await expect(drawer).toBeVisible();
  await expect(page).not.toHaveURL(/vendor=/);
  await expect(field(drawer, "Service provided")).toHaveValue(azureDevOps.service);
  await expect(field(drawer, "Legal entity")).toHaveValue("Microsoft Corporation");
  await expect(field(drawer, "Country")).toHaveValue("United States");
  expect(catalogReads).toContainEqual({ catalogVendorId: "azure-devops", before: null });
  expect(reads).toContainEqual({ search: "Azure DevOps", before: null });

  await answerOwnUse(page, drawer);
  await drawer.getByRole("button", { name: "Add vendor", exact: true }).click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    name: "Azure DevOps",
    service: azureDevOps.service,
    catalogVendorId: "azure-devops",
  });

  // An active legacy/manual record with catalogVendorId: null and the same name still opens the existing record.
  await page.goto("/?view=vendors");
  const legacyDrawer = await openAddDrawer(page);
  await pickVendor(page, legacyDrawer, "Ironhost");
  await expect(legacyDrawer).toBeHidden();
  await expect(page).toHaveURL(/vendor=18(?:&|$)/);
  await expect(page.getByRole("heading", { name: "Ironhost", exact: true, level: 1 })).toBeVisible();
  expect(writes).toHaveLength(1);
});

test("gated catalog certifications display Sign-in or NDA required instead of Gated", async ({ page }) => {
  const gatedVendor = catalogVendor({
    id: "gatedhost",
    name: "Gatedhost",
    certifications: [
      { ...statedCertification("SOC 2 Type II", "https://trust.gatedhost.example/soc2", "2026-12-03"), access: "gated" },
      { ...statedCertification("ISO/IEC 27001", "https://trust.gatedhost.example/iso", "2026-12-03"), access: "trust-portal" },
      { ...statedCertification("SOC 3", "https://trust.gatedhost.example/soc3", "2026-12-03"), access: "public" },
      { ...statedCertification("Penetration test", "https://trust.gatedhost.example/pentest", "2026-12-03"), access: "on-request" },
    ],
  });
  await openRegister(page, { vendors: [gatedVendor] });
  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Gatedhost");
  await expandCatalogDetails(drawer);
  const reference = drawer.getByRole("region", { name: "Gatedhost", exact: true });

  const soc2 = reference.getByRole("listitem").filter({ hasText: "SOC 2 Type II" });
  await expect(soc2).toContainText("Sign-in or NDA required");
  await expect(soc2).not.toContainText(/\bGated\b/);
  await expect(reference.getByRole("listitem").filter({ hasText: "ISO/IEC 27001" })).toContainText("Trust portal");
  await expect(reference.getByRole("listitem").filter({ hasText: "SOC 3" })).toContainText("Public");
  await expect(reference.getByRole("listitem").filter({ hasText: "Penetration test" })).toContainText("On request");
});

test("adding a vendor by hand starts Data shared and Processing role empty until both are chosen", async ({ page }) => {
  const { writes } = await openRegister(page);
  const drawer = await openAddDrawer(page);

  await expect(drawer.getByRole("combobox", { name: /^Data shared/ })).not.toContainText("No company data");
  await expect(drawer.getByRole("combobox", { name: /^Processing role/ })).not.toContainText("Not a processor");

  // Untouched empty form still closes immediately without asking to discard.
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(discardDialog(page)).toHaveCount(0);

  const manual = await openAddDrawer(page);
  const manualAdd = manual.getByRole("button", { name: "Add vendor", exact: true });
  await field(manual, "Name").fill("Hand typed");
  await field(manual, "Service provided").fill("Typed by hand");
  await field(manual, "Country").fill("Germany");
  await expect(manualAdd).toBeDisabled();

  await manual.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Personal data", exact: true }).click();
  await expect(manualAdd).toBeDisabled();

  await manual.getByRole("combobox", { name: /^Processing role/ }).click();
  await page.getByRole("option", { name: "Processor", exact: true }).click();
  await expect(manualAdd).toBeEnabled();
  await manualAdd.click();

  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    name: "Hand typed",
    dataShared: "personal",
    processingRole: "processor",
    catalogVendorId: null,
  });
});

test("catalog facts render sparse empty branches and populated metadata, entity roles, and certification details accurately", async ({ page }) => {
  const sparse = catalogVendor({
    id: "sparsehost",
    name: "Sparsehost",
    parent: null,
    typicalDataAccess: [],
    certifications: [],
    lastChecked: "2026-11-18",
    legalEntities: [
      legalEntity("Sparsehost Holdings", null, { role: null, sourceUrl: null }),
      legalEntity("Sparsehost UK Ltd", "GB", { role: null, sourceUrl: null }),
    ],
  });
  const populated = catalogVendor({
    id: "fullhost",
    name: "Fullhost",
    parent: null,
    typicalDataAccess: ["employee-personal-data", "audit-logs"],
    lastChecked: "2026-11-29",
    legalEntities: [
      legalEntity("Fullhost US Inc.", "us", { role: "US contracting entity", sourceUrl: "https://fullhost.example/legal/us", dateRead: "2026-11-28" }),
      legalEntity("Fullhost GmbH", "DE", { role: null, sourceUrl: null, dateRead: "2026-11-28" }),
    ],
    certifications: [
      statedCertification("SOC 2 Type II", "https://trust.fullhost.example/soc2", "2026-11-28", {
        scope: null,
        periodOrExpiry: "2025-10 to 2026-09",
        access: null,
      }),
      statedCertification("ISO/IEC 27001", "https://trust.fullhost.example/iso", "2026-11-28", {
        scope: "Core platform",
        periodOrExpiry: "Valid until Dec 2027",
        access: "trust-portal",
      }),
      statedCertification("other", "https://trust.fullhost.example/hipaa", "2026-11-28", {
        scope: "HIPAA BAA",
        periodOrExpiry: null,
        access: null,
      }),
    ],
  });

  await openRegister(page, { vendors: [sparse, populated] });
  const drawer = await openAddDrawer(page);

  await pickVendor(page, drawer, "Sparsehost");
  await expandCatalogDetails(drawer);
  const sparseRef = drawer.getByRole("region", { name: "Sparsehost", exact: true });
  await expect(sparseRef.locator('time[datetime="2026-11-18"]')).toBeVisible();
  await expect(sparseRef.getByRole("term")).toHaveCount(0);
  const sparseEntities = sparseRef.getByRole("region", { name: "Legal entities" });
  await expect(sparseEntities.getByRole("listitem")).toHaveCount(2);
  const holdings = sparseEntities.getByRole("listitem").filter({ hasText: "Sparsehost Holdings" });
  await expect(holdings).toContainText(/not stated/i);
  await expect(holdings.getByRole("link")).toHaveCount(0);
  const uk = sparseEntities.getByRole("listitem").filter({ hasText: "Sparsehost UK Ltd" });
  await expect(uk).toContainText("United Kingdom");
  await expect(uk.getByRole("link")).toHaveCount(0);
  const sparseCerts = sparseRef.getByRole("region", { name: "Certifications" });
  await expect(sparseCerts.getByRole("listitem")).toHaveCount(0);
  await expect(sparseCerts).toContainText(/none/i);

  await pickVendor(page, drawer, "Fullhost");
  const fullRef = drawer.getByRole("region", { name: "Fullhost", exact: true });
  await expect(fullRef.locator('time[datetime="2026-11-29"]')).toBeVisible();
  const handles = fullRef.getByRole("term").filter({ hasText: /^Usually handles$/ }).locator("+ dd");
  await expect(handles).toContainText("Employee personal data, Audit logs");

  const fullEntities = fullRef.getByRole("region", { name: "Legal entities" });
  const usEntity = fullEntities.getByRole("listitem").filter({ hasText: "Fullhost US Inc." });
  await expect(usEntity).toContainText("United States");
  await expect(usEntity).toContainText("US contracting entity");
  await expect(usEntity.getByRole("link", { name: /^Source of Fullhost US Inc\./ })).toHaveAttribute("href", "https://fullhost.example/legal/us");
  const deEntity = fullEntities.getByRole("listitem").filter({ hasText: "Fullhost GmbH" });
  await expect(deEntity).toContainText("Germany");
  await expect(deEntity.getByRole("link")).toHaveCount(0);

  const fullCerts = fullRef.getByRole("region", { name: "Certifications" });
  const accessLabels = ["Public", "Trust portal", "On request", "Sign-in or NDA required"];

  const soc2 = fullCerts.getByRole("listitem").filter({ hasText: "SOC 2 Type II" });
  await expect(soc2).toContainText("2025-10 to 2026-09");
  await expect(soc2.getByRole("link", { name: /^Source of SOC 2 Type II, 2025-10 to 2026-09/ }))
    .toHaveAttribute("href", "https://trust.fullhost.example/soc2");
  for (const label of accessLabels) await expect(soc2, label).not.toContainText(label);

  const iso = fullCerts.getByRole("listitem").filter({ hasText: "ISO/IEC 27001" });
  await expect(iso).toContainText("Core platform, Valid until Dec 2027");
  await expect(iso).toContainText("Trust portal");
  await expect(iso.getByRole("link", { name: /^Source of ISO\/IEC 27001, Core platform, Valid until Dec 2027/ }))
    .toHaveAttribute("href", "https://trust.fullhost.example/iso");

  const other = fullCerts.getByRole("listitem").filter({ hasText: "HIPAA BAA" });
  await expect(other.getByText("Other", { exact: true })).toBeVisible();
  await expect(other.getByText("other", { exact: true })).toHaveCount(0);
  await expect(other.getByRole("link", { name: /^Source of Other, HIPAA BAA/ }))
    .toHaveAttribute("href", "https://trust.fullhost.example/hipaa");
  for (const label of accessLabels) await expect(other, label).not.toContainText(label);
});

test("switching from a populated catalog vendor to a sparse one clears optional fields, resets operator answers, and submits nulls", async ({ page }) => {
  const barehost = catalogVendor({
    id: "barehost",
    name: "Barehost",
    service: "Bare-metal telemetry relay",
    website: "https://barehost.example",
    legalEntities: [],
    trustPageUrl: null,
    securityPageUrl: null,
    dpaUrl: null,
    subprocessorsUrl: null,
  });
  const { writes } = await openRegister(page, { vendors: [paperlane, barehost] });
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });

  await pickVendor(page, drawer, "Paperlane");
  await expect(field(drawer, "Legal entity")).toHaveValue("Paperlane GmbH");
  await expect(field(drawer, "Trust page")).toHaveValue("https://trust.paperlane.example/");
  await expect(field(drawer, "Security page")).toHaveValue("https://paperlane.example/security");
  await expect(field(drawer, "Data processing agreement link")).toHaveValue("");
  await expect(field(drawer, "Subprocessor list")).toHaveValue("https://paperlane.example/legal/subprocessors");
  // A link the operator used belongs to the vendor it was offered for: the next pick starts the field empty again.
  await drawer.getByRole("button", { name: "Use this link", exact: true }).click();
  await expect(field(drawer, "Data processing agreement link")).toHaveValue("https://paperlane.example/legal/dpa");
  await expect(drawer.getByRole("button", { name: "Use this link", exact: true })).toHaveCount(0);

  await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Personal data", exact: true }).click();
  await drawer.getByRole("combobox", { name: /^Processing role/ }).click();
  await page.getByRole("option", { name: "Processor", exact: true }).click();
  await expect(add).toBeEnabled();

  await pickVendor(page, drawer, "Barehost");
  await expect(field(drawer, "Name")).toHaveValue("Barehost");
  await expect(field(drawer, "Service provided")).toHaveValue(barehost.service);
  await expect(field(drawer, "Website")).toHaveValue("https://barehost.example");
  for (const label of ["Legal entity", "Country", "Trust page", "Security page", "Data processing agreement link", "Subprocessor list"]) {
    await expect(field(drawer, label), label).toHaveValue("");
  }
  await expect(drawer.getByRole("combobox", { name: /^Data shared/ })).not.toContainText("Personal data");
  await expect(drawer.getByRole("combobox", { name: /^Processing role/ })).not.toContainText("Processor");
  await expect(add).toBeDisabled();

  await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
  await page.getByRole("option", { name: "Internal data", exact: true }).click();
  await expect(add).toBeDisabled();

  await drawer.getByRole("combobox", { name: /^Processing role/ }).click();
  await page.getByRole("option", { name: "Not a processor", exact: true }).click();
  await expect(add).toBeDisabled();

  await field(drawer, "Country").fill("Netherlands");
  await expect(add).toBeEnabled();
  await add.click();

  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    name: "Barehost",
    service: barehost.service,
    country: "Netherlands",
    dataShared: "internal",
    processingRole: "none",
    legalEntity: null,
    website: "https://barehost.example",
    trustPageUrl: null,
    securityPageUrl: null,
    dpaUrl: null,
    subprocessorsUrl: null,
    catalogVendorId: "barehost",
  });
});

test("typing a non-matching query in the catalog picker offers zero options and clearing restores the selectable list", async ({ page }) => {
  await openRegister(page);
  const drawer = await openAddDrawer(page);
  const search = catalogPicker(drawer);

  await search.click();
  await expect(page.getByRole("option")).toHaveCount(catalog.length);

  await search.fill("zzzz-no-such-vendor");
  for (const vendor of catalog) {
    await expect(page.getByRole("option", { name: new RegExp(`^${vendor.name}`) }), vendor.name).toHaveCount(0);
  }
  await expect(page.getByRole("option", { disabled: false })).toHaveCount(0);

  await search.fill("");
  await expect(page.getByRole("option")).toHaveCount(catalog.length);
  await page.getByRole("option", { name: /^Paperlane/ }).click();
  await expect(field(drawer, "Name")).toHaveValue("Paperlane");
});

test("entering a contract or DPA reference reveals its signed date, requires the date before saving, and submits both", async ({ page }) => {
  const { writes } = await openRegister(page);
  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });

  await field(drawer, "Name").fill("Signed Vendor");
  await field(drawer, "Service provided").fill("Managed queue service");
  await answerOwnUse(page, drawer);
  await field(drawer, "Country").fill("Ireland");
  await expect(add).toBeEnabled();

  const contractSigned = drawer.getByLabel("Contract signed");
  const agreementSigned = drawer.getByLabel("Agreement signed");
  await expect(contractSigned).toHaveCount(0);
  await expect(agreementSigned).toHaveCount(0);

  await field(drawer, "Contract reference").fill("MSA-2026-09");
  await expect(contractSigned).toBeVisible();
  await expect(add).toBeDisabled();
  await field(drawer, "Contract reference").fill("");
  await expect(contractSigned).toHaveCount(0);
  await expect(add).toBeEnabled();

  await field(drawer, "Contract reference").fill("MSA-2026-09");
  await expect(add).toBeDisabled();
  await contractSigned.fill("2026-05-12");
  await expect(add).toBeEnabled();

  const dpaReference = drawer.getByRole("textbox", { name: /^Data processing agreement(?! link)/ });
  await dpaReference.fill("DPA-2026-09");
  await expect(agreementSigned).toBeVisible();
  await expect(add).toBeDisabled();
  await dpaReference.fill("");
  await expect(agreementSigned).toHaveCount(0);
  await expect(add).toBeEnabled();

  await dpaReference.fill("DPA-2026-09");
  await expect(add).toBeDisabled();
  await agreementSigned.fill("2026-05-14");
  await expect(add).toBeEnabled();

  await add.click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    name: "Signed Vendor",
    contractReference: "MSA-2026-09",
    contractSignedOn: "2026-05-12",
    dpaReference: "DPA-2026-09",
    dpaSignedOn: "2026-05-14",
  });
});

test("a failed vendor creation preserves entered form fields, shows an alert, and retries with the same requestId", async ({ page }) => {
  await openRegister(page);
  const attempts: Written[] = [];
  const created = registered({ id: "31", name: "Retry Mail", status: "proposed", change: "created", tier: null, tierAnswers: null });
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    attempts.push(route.request().postDataJSON() as Written);
    if (attempts.length === 1) return route.fulfill({ status: 500, json: { error: "internal_error" } });
    return route.fulfill({ status: 201, json: { access: manager, vendor: created } });
  });

  const drawer = await openAddDrawer(page);
  const add = drawer.getByRole("button", { name: "Add vendor", exact: true });
  await field(drawer, "Name").fill("Retry Mail");
  await field(drawer, "Service provided").fill("Outbound email");
  await answerOwnUse(page, drawer);
  await field(drawer, "Country").fill("Germany");
  await field(drawer, "Contract reference").fill("MSA-77");
  await drawer.getByLabel("Contract signed").fill("2026-06-01");
  await field(drawer, "Website").fill("https://retrymail.example");

  await add.click();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(drawer).toBeVisible();
  await expect(field(drawer, "Name")).toHaveValue("Retry Mail");
  await expect(field(drawer, "Service provided")).toHaveValue("Outbound email");
  await expect(field(drawer, "Country")).toHaveValue("Germany");
  await expect(field(drawer, "Contract reference")).toHaveValue("MSA-77");
  await expect(field(drawer, "Website")).toHaveValue("https://retrymail.example");
  expect(attempts).toHaveLength(1);

  await add.click();
  await expect(page).toHaveURL(/peek=vendor(?:%3A|:)31/);
  expect(attempts).toHaveLength(2);
  expect(typeof attempts[0]!.requestId).toBe("string");
  expect(attempts[1]!.requestId).toBe(attempts[0]!.requestId);
  expect(attempts[1]).toMatchObject({
    name: "Retry Mail",
    service: "Outbound email",
    country: "Germany",
    contractReference: "MSA-77",
    contractSignedOn: "2026-06-01",
    website: "https://retrymail.example",
  });
});

test("a 401 from the vendor catalog hands off to session expiry without rendering the catalog retry banner", async ({ page }) => {
  await openRegister(page, { catalog: (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }) });
  await page.getByRole("button", { name: "Add vendor", exact: true }).first().click();

  await expect(page.getByRole("heading", { name: "Sign in to view vendors" })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Add vendor", exact: true })).toBeHidden();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: /catalog/i })).toHaveCount(0);
});

test("duplicate lookup follows nextBefore on the catalogVendorId query past an ended match to open an active renamed vendor", async ({ page }) => {
  const endedMatch = registered({
    id: "21",
    name: "Paperlane Legacy",
    catalogVendorId: "paperlane",
    status: "ended",
    endedOn: "2026-09-01",
  });
  const activeRenamed = registered({
    id: "22",
    name: "Paperlane Europe (renamed)",
    catalogVendorId: "paperlane",
    status: "in_use",
  });
  const { reads, catalogReads, writes } = await openRegister(page, {
    records: [endedMatch, activeRenamed],
    registerPages: (_search, before, catalogVendorId) => {
      if (catalogVendorId === "paperlane") {
        return before === null
          ? { vendors: [endedMatch], nextBefore: "cursor-page-2" }
          : { vendors: [activeRenamed], nextBefore: null };
      }
      return { vendors: [], nextBefore: null };
    },
  });

  const drawer = await openAddDrawer(page);
  await pickVendor(page, drawer, "Paperlane");

  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/vendor=22(?:&|$)/);
  await expect(page.getByRole("heading", { name: "Paperlane Europe (renamed)", exact: true, level: 1 })).toBeVisible();
  expect(catalogReads).toEqual([
    { catalogVendorId: "paperlane", before: null },
    { catalogVendorId: "paperlane", before: "cursor-page-2" },
  ]);
  expect(reads.filter(({ search }) => search !== null)).toEqual([]);
  expect(writes).toEqual([]);
});

test("catalogMark maps every shipped catalog vendor to its connector or vendor mark, and returns null for unknown vendors", () => {
  const webRoot = fileURLToPath(new URL("..", import.meta.url));
  const shipped = (JSON.parse(readFileSync(join(webRoot, "../api/vendor-catalog/vendor-catalog.json"), "utf8")) as {
    vendors: CatalogVendor[];
  }).vendors;
  const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as {
    components: { schemas: { ConnectorProvider: { enum: string[] } } };
  };
  const thirdPartyProviders = openapi.components.schemas.ConnectorProvider.enum.filter(
    (provider) => provider !== "email_domain" && provider !== "people_joins",
  );
  const expectedConnectorCatalogIds: Record<string, string> = {
    github: "github",
    slack: "slack",
    "google-workspace": "google_workspace",
    "google-cloud": "google_cloud",
    "microsoft-azure": "azure",
    "amazon-web-services": "aws",
    "microsoft-entra-id": "entra",
    okta: "okta",
    rippling: "rippling",
    jumpcloud: "jumpcloud",
    supabase: "supabase",
    vercel: "vercel",
    cloudflare: "cloudflare",
    netlify: "netlify",
    heroku: "heroku",
    render: "render",
    digitalocean: "digitalocean",
    "mongodb-atlas": "mongodb_atlas",
    "microsoft-intune": "intune",
    jamf: "jamf_pro",
    kandji: "kandji",
    "azure-devops": "azure_devops",
    bitbucket: "bitbucket",
    gitlab: "gitlab",
    crowdstrike: "crowdstrike_falcon",
    "microsoft-defender-for-endpoint": "microsoft_defender_endpoint",
    datadog: "datadog",
    knowbe4: "knowbe4",
    "1password": "onepassword",
    pagerduty: "pagerduty",
    bamboohr: "bamboohr",
    deel: "deel",
    atlassian: "jira",
    linear: "linear",
    snyk: "snyk",
    sophos: "sophos_central",
    snowflake: "snowflake",
    tenable: "tenable_vm",
    qualys: "qualys_vmdr",
  };
  const byId = new Map(shipped.map((vendor) => [vendor.id, vendor]));

  for (const [catalogId, provider] of Object.entries(expectedConnectorCatalogIds)) {
    const entry = byId.get(catalogId);
    expect(entry, catalogId).toBeDefined();
    expect(catalogMark(entry!), catalogId).toEqual({ kind: "connector", id: provider });
  }
  const mappedConnectorProviders = [
    ...new Set(shipped.map((vendor) => catalogMark(vendor)).filter((mark) => mark?.kind === "connector").map((mark) => mark!.id)),
  ].sort();
  expect(mappedConnectorProviders).toEqual([...thirdPartyProviders].sort());

  for (const vendorId of ["posthog", "sentry", "resend"]) {
    expect(Object.hasOwn(vendorMarks, vendorId), vendorId).toBe(true);
    const entry = byId.get(vendorId);
    expect(entry, vendorId).toBeDefined();
    expect(catalogMark(entry!), vendorId).toEqual({ kind: "vendor", id: vendorId });
  }
  for (const vendorId of Object.keys(vendorMarks)) {
    const entry = byId.get(vendorId);
    expect(entry, vendorId).toBeDefined();
    expect(catalogMark(entry!), vendorId).toEqual({ kind: "vendor", id: vendorId });
  }

  const unmarkedShipped = shipped.filter(
    (vendor) => !Object.hasOwn(expectedConnectorCatalogIds, vendor.id) && !Object.hasOwn(vendorMarks, vendor.id),
  );
  expect(unmarkedShipped).toEqual([]);

  expect(catalogMark(paperlane)).toBeNull();
  expect(vendorMark(null)).toBeNull();
  expect(vendorMark(undefined)).toBeNull();
  expect(vendorMark("")).toBeNull();
  expect(vendorMark("   ")).toBeNull();
  expect(vendorMark(" POSTHOG ")).toEqual({ kind: "vendor", id: "posthog" });
  expect(vendorMark("Rippling")).toEqual({ kind: "connector", id: "rippling" });
});

test("catalog facts render marks for connector-backed and vendor-marked vendors and omit them for unmarked vendors", async ({ page }) => {
  const ripplingCatalog = catalogVendor({
    id: "rippling",
    name: "Rippling",
    service: "HR, payroll, and device management",
    category: "people-hr-and-recruiting",
  });
  const posthogCatalog = catalogVendor({
    id: "posthog",
    name: "PostHog",
    service: "Product analytics and session replay",
    category: "analytics-and-product",
  });
  await openRegister(page, { vendors: [ripplingCatalog, posthogCatalog, paperlane] });
  const drawer = await openAddDrawer(page);

  await catalogPicker(drawer).click();
  await expect(page.getByRole("option")).toHaveCount(3);

  for (const name of ["Rippling", "PostHog"]) {
    await pickVendor(page, drawer, name);
    await expandCatalogDetails(drawer);
    const reference = drawer.getByRole("region", { name, exact: true });
    const heading = reference.getByRole("heading", { name, exact: true });
    const mark = heading.locator("xpath=ancestor::*[@data-mark][1]");
    await expect(mark, name).toHaveAttribute("data-mark", "file");
    expect(await mark.locator(".oc-mark-slot img").count(), name).toBeGreaterThanOrEqual(1);
    await expect(mark.locator(".oc-mark-slot img").first(), name).toHaveAttribute("alt", "");
    await expect(reference.locator(".oc-mark-tile"), name).toHaveCount(0);
  }

  await pickVendor(page, drawer, "Paperlane");
  const unmarkedRef = drawer.getByRole("region", { name: "Paperlane", exact: true });
  await expect(unmarkedRef.getByRole("heading", { name: "Paperlane", exact: true })).toBeVisible();
  await expect(unmarkedRef.locator("[data-mark], img, .oc-mark-tile, .oc-mark-slot")).toHaveCount(0);
});

test("vendor list, peek, and record render marks for marked vendors and no placeholder for unmarked vendors", async ({ page }) => {
  const ripplingReg = registered({ id: "51", name: "Rippling", service: "HR platform", catalogVendorId: "rippling" });
  const posthogReg = registered({ id: "52", name: "PostHog", service: "Product analytics", catalogVendorId: "posthog" });
  const paperlaneReg = registered({ id: "53", name: "Paperlane", service: "Document signing", catalogVendorId: "paperlane" });
  const customReg = registered({ id: "54", name: "Custom Payroll", service: "Payroll service", catalogVendorId: null });
  const all = [ripplingReg, posthogReg, paperlaneReg, customReg];

  await openRegister(page, {
    records: all,
    registerPages: (search, _before, catalogVendorId) => ({
      vendors: search === null && catalogVendorId === null ? all : [],
      nextBefore: null,
    }),
  });

  const table = page.getByRole("table", { name: "Vendors" });
  for (const vendor of all) {
    await expect(table.getByRole("link", { name: vendor.name, exact: true })).toBeVisible();
  }
  await expect(table.locator("[data-mark]")).toHaveCount(2);

  for (const vendor of [ripplingReg, posthogReg]) {
    await table.getByRole("link", { name: vendor.name, exact: true }).click();
    const peek = page.getByRole("dialog", { name: vendor.name, exact: true });
    await expect(peek).toBeVisible();
    const mark = peek.locator("[data-mark]");
    await expect(mark, vendor.name).toHaveCount(1);
    await expect(mark, vendor.name).toHaveAttribute("data-mark", "file");
    expect(await mark.locator(".oc-mark-slot img").count(), vendor.name).toBeGreaterThanOrEqual(1);
    await expect(mark.locator(".oc-mark-slot img").first(), vendor.name).toHaveAttribute("alt", "");
    await expect(peek.locator(".oc-mark-tile"), vendor.name).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(peek).toBeHidden();
  }

  for (const vendor of [paperlaneReg, customReg]) {
    await table.getByRole("link", { name: vendor.name, exact: true }).click();
    const peek = page.getByRole("dialog", { name: vendor.name, exact: true });
    await expect(peek).toBeVisible();
    await expect(peek.locator("[data-mark], img, .oc-mark-tile, .oc-mark-slot"), vendor.name).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(peek).toBeHidden();
  }

  for (const vendor of [ripplingReg, posthogReg]) {
    await page.goto(`/?view=vendors&vendor=${vendor.id}`);
    const heading = page.getByRole("heading", { level: 1, name: vendor.name, exact: true });
    await expect(heading).toBeVisible();
    const mark = heading.locator("xpath=ancestor::*[@data-mark][1]");
    await expect(mark, vendor.name).toHaveAttribute("data-mark", "file");
    expect(await mark.locator(".oc-mark-slot img").count(), vendor.name).toBeGreaterThanOrEqual(1);
    await expect(mark.locator(".oc-mark-slot img").first(), vendor.name).toHaveAttribute("alt", "");
    await expect(page.getByRole("main").locator(".oc-mark-tile"), vendor.name).toHaveCount(0);
  }

  for (const vendor of [paperlaneReg, customReg]) {
    await page.goto(`/?view=vendors&vendor=${vendor.id}`);
    const heading = page.getByRole("heading", { level: 1, name: vendor.name, exact: true });
    await expect(heading).toBeVisible();
    await expect(heading.locator("xpath=ancestor::*[@data-mark]"), vendor.name).toHaveCount(0);
    await expect(page.getByRole("main").locator("[data-mark], img, .oc-mark-tile, .oc-mark-slot"), vendor.name).toHaveCount(0);
  }
});
