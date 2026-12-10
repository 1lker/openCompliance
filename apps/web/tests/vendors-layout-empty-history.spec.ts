import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorPage = components["schemas"]["VendorPage"];
type Tiering = components["schemas"]["Tiering"];
type PackSummary = components["schemas"]["PackSummary"];

const operator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya", "Priya Shah");
const listPath = /\/api\/vendors(?:\?|$)/;

const tiering: Tiering = {
  formatVersion: 2,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: {
    source: "GDPR Art. 28",
    tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" },
  },
  questions: [
    {
      id: "system_access",
      text: "Does the vendor get access to your systems or networks?",
      help: "Answer Yes if the vendor's software or staff can connect to your systems, accounts, or internal network; Yes sets at least Medium tier.",
      source: "ISO/IEC 27001:2022 A.5.19 and A.5.20; SOC 2 CC9.2",
      options: [
        { id: "no", label: "No", tier: "low" },
        { id: "yes", label: "Yes", tier: "medium" },
      ],
    },
    {
      id: "service_dependency",
      text: "Would an outage of the vendor stop a service in program scope?",
      help: "Answer Yes if an outage at this vendor would interrupt a customer-facing or internal service in your program; Yes sets at least Medium tier.",
      source: "ISO/IEC 27001:2022 A.5.21 and A.5.22; SOC 2 CC9.2",
      options: [
        { id: "no", label: "No", tier: "low" },
        { id: "yes", label: "Yes", tier: "medium" },
      ],
    },
  ],
  tiers: [
    { id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" },
    { id: "medium", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "questionnaire", "certificate"], source: "SOC 2 CC9.2" },
    { id: "low", reviewInterval: "yearly", reviewMustExamineOneOf: [], source: "ISO/IEC 27001:2022 A.5.19" },
  ],
};

function makePack(framework: string, name: string, edition: string, active: boolean): PackSummary {
  return {
    origin: "shipped",
    framework,
    edition,
    name,
    sourceNote: "Shipped framework pack.",
    licenceNote: "Apache-2.0",
    requirementCount: 10,
    mappedRequirementCount: 0,
    active,
    activation: active ? { activatedAt: "2026-11-01T09:00:00Z", activatedByMemberId: priya.id, activatedBy: priya } : null,
    recorded: active ? { recordedAt: "2026-11-01T09:00:00Z", recordedByMemberId: priya.id, recordedBy: priya } : null,
    readiness: null,
  };
}

const cloudHost: Vendor = {
  id: "14",
  name: "Cloud Analytics Host",
  service: "Hosts customer event analytics and billing dashboards.",
  ownerMemberId: priya.id,
  owner: priya,
  status: "in_use",
  dataShared: "personal",
  processingRole: "processor",
  country: "United States",
  contractReference: "MSA-2026-14",
  contractSignedOn: "2026-06-01",
  dpaReference: null,
  dpaSignedOn: null,
  dpaExemptionReason: "Standard contractual clauses incorporated into enterprise MSA.",
  tier: "high",
  tierAnswers: { system_access: "yes", service_dependency: "yes" },
  tierAssessedOn: "2026-12-09",
  lastReviewedOn: "2026-12-09",
  nextReviewOn: "2027-12-09",
  reviewState: "upcoming",
  certificateState: "valid",
  certificateName: "SOC 2 Type II",
  certificateExpiresOn: "2027-09-30",
  approvedOn: "2026-12-09",
  approvedByMemberId: priya.id,
  approvedBy: priya,
  approvalConditions: null,
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  legalEntity: "Cloud Analytics Host Inc.",
  website: "https://analytics.example",
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  change: "in_use",
  revision: 4,
  createdAt: "2026-12-09T20:00:00Z",
  createdByMemberId: priya.id,
  revisedAt: "2026-12-09T21:12:00Z",
  revisedByMemberId: priya.id,
  revisedBy: priya,
};

const untieredVendor: Vendor = {
  ...cloudHost,
  id: "15",
  name: "Relay Telemetry",
  service: "Collects application logs and traces.",
  status: "proposed",
  dataShared: "internal",
  dpaExemptionReason: null,
  tier: null,
  tierAnswers: null,
  tierAssessedOn: null,
  lastReviewedOn: null,
  nextReviewOn: null,
  reviewState: "not_scheduled",
  certificateState: "no_certificate",
  certificateName: null,
  certificateExpiresOn: null,
  approvedOn: null,
  approvedByMemberId: null,
  approvedBy: null,
  change: "created",
  revision: 1,
};

async function routeSession(page: Page, packs: PackSummary[] = []) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: memberPage(operator, [[priya.id, priya.displayName]]),
  }));
}

async function expectNoViolations(page: Page) {
  const scan = await scanAccessibility(page, (axe) => axe.include("#astryx-app-shell-main").withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
}

test("Vendors register fits within 768 px without horizontal overflow and keeps Certificate visible", { tag: ["@tablet", "@narrow"] }, async ({ page }) => {
  await routeSession(page);
  await page.route(listPath, (route) => route.fulfill({
    json: {
      access: operator,
      tiering,
      vendors: [cloudHost, untieredVendor],
      total: 2,
      nextBefore: null,
      owners: [priya],
    } satisfies VendorPage,
  }));

  await page.goto("/vendors");
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("link", { name: cloudHost.name })).toBeVisible();

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const overflow = await page.evaluate(() => {
    const docOverflow = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
    const main = document.querySelector("main, [role='main']");
    const mainOverflow = main ? main.scrollWidth > main.clientWidth + 1 : false;
    const tableEl = document.querySelector("table");
    const tableOverflow = tableEl ? tableEl.scrollWidth > tableEl.clientWidth + 1 : false;
    const wrapper = tableEl?.parentElement;
    const wrapperOverflow = wrapper ? wrapper.scrollWidth > wrapper.clientWidth + 1 : false;
    return { docOverflow, mainOverflow, tableOverflow, wrapperOverflow };
  });
  expect(overflow).toEqual({
    docOverflow: false,
    mainOverflow: false,
    tableOverflow: false,
    wrapperOverflow: false,
  });

  if (viewportWidth >= 640) {
    const certHeader = table.getByRole("columnheader", { name: "Certificate", exact: true });
    const certCell = table.getByText("Valid until 30 Sep 2027", { exact: true });
    await expect(certHeader).toBeVisible();
    await expect(certCell).toBeVisible();

    const certHeaderBox = await certHeader.boundingBox();
    const certCellBox = await certCell.boundingBox();
    expect(certHeaderBox).not.toBeNull();
    expect(certCellBox).not.toBeNull();
    expect(certHeaderBox!.x + certHeaderBox!.width).toBeLessThanOrEqual(viewportWidth + 1);
    expect(certCellBox!.x + certCellBox!.width).toBeLessThanOrEqual(viewportWidth + 1);

    const row = table.getByRole("row").filter({ hasText: cloudHost.name });
    await expect(row).toContainText(priya.displayName);
    await expect(row).toContainText("High");
    await expect(row).toContainText("In use");
    await expect(row).toContainText("9 Dec 2027");
  }

  await expectNoViolations(page);
});

test("empty Vendors and Subprocessors registers hide filters and keep one Add action, while filtered-empty keeps filters", { tag: "@narrow" }, async ({ page }) => {
  await routeSession(page);
  let storedVendors: Vendor[] = [];
  await page.route(listPath, (route) => {
    const query = new URL(route.request().url()).searchParams;
    const view = query.get("view") ?? "all";
    const search = (query.get("search") ?? "").trim().toLowerCase();
    const base = view === "subprocessors"
      ? storedVendors.filter((vendor) => vendor.processingRole === "subprocessor" && vendor.status === "in_use")
      : storedVendors;
    const matching = search ? base.filter((vendor) => vendor.name.toLowerCase().includes(search)) : base;
    return route.fulfill({
      json: {
        access: operator,
        tiering,
        vendors: matching,
        total: matching.length,
        nextBefore: null,
        owners: storedVendors.length > 0 ? [priya] : [],
      } satisfies VendorPage,
    });
  });

  // 1. Truly empty Vendors register: no filters, no count line, one Add vendor button (in the header).
  await page.goto("/vendors");
  const tabpanel = page.getByRole("tabpanel");
  await expect(tabpanel.getByRole("heading", { level: 2 })).toBeVisible();
  await expect(page.getByRole("searchbox")).toHaveCount(0);
  await expect(page.getByRole("combobox")).toHaveCount(0);
  await expect(page.getByText(/\d+ of \d+/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add vendor", exact: true })).toHaveCount(1);
  await expect(tabpanel.getByRole("button", { name: "Add vendor", exact: true })).toHaveCount(0);
  await expectNoViolations(page);

  // Header Add vendor opens the drawer cleanly.
  await page.getByRole("button", { name: "Add vendor", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Add vendor", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Add vendor", exact: true })).toHaveCount(0);

  // 2. Truly empty Subprocessors tab: no filters, no repeated intro paragraph above the empty state.
  await page.getByRole("tab", { name: "Subprocessors", exact: true }).click();
  await expect(page).toHaveURL(/list=subprocessors/);
  await expect(tabpanel.getByRole("heading", { level: 2 })).toBeVisible();
  await expect(page.getByRole("searchbox")).toHaveCount(0);
  await expect(page.getByRole("combobox")).toHaveCount(0);
  const directChildren = await tabpanel.evaluate((panel) => panel.children.length);
  expect(directChildren).toBe(1);
  await expectNoViolations(page);

  // 3. Populated register filtered down to zero matches keeps its filters and offers Clear filters.
  storedVendors = [cloudHost];
  await page.goto("/vendors");
  const searchbox = page.getByRole("searchbox", { name: "Search vendors" });
  await expect(searchbox).toBeVisible();
  await expect(page.getByRole("combobox")).toHaveCount(3);
  await expect(page.getByRole("table", { name: "Vendors" }).getByRole("link", { name: cloudHost.name })).toBeVisible();

  await searchbox.fill("no-matching-vendor");
  await expect(page.getByRole("table", { name: "Vendors" })).toHaveCount(0);
  await expect(searchbox).toBeVisible();
  await expect(page.getByRole("combobox")).toHaveCount(3);
  const clearFilters = page.getByRole("button", { name: "Clear filters", exact: true });
  await expect(clearFilters).toBeVisible();

  await clearFilters.click();
  await expect(page.getByRole("table", { name: "Vendors" }).getByRole("link", { name: cloudHost.name })).toBeVisible();
});

test("tier questions show plain help and restrict clause references to frameworks active in the workspace", async ({ page }) => {
  let packs: PackSummary[] = [
    makePack("aicpa-soc2-security", "SOC 2 Security (Common Criteria)", "2017", true),
    makePack("iso-iec-27001", "ISO/IEC 27001", "2022", false),
  ];
  const writes: Array<Record<string, unknown>> = [];
  let current = untieredVendor;

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs } }));
  await page.route("**/api/vendors/15", (route) => route.fulfill({
    json: {
      access: operator,
      tiering,
      vendor: current,
      reviews: [],
      revisions: [current],
      revisionsNextBefore: null,
    } satisfies VendorDetail,
  }));
  await page.route("**/api/vendors/15/tier", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    current = { ...current, tier: "medium", tierAnswers: body.answers as Record<string, string>, revision: 2, change: "tiered" };
    return route.fulfill({ status: 201, json: { access: operator, vendor: current } });
  });

  // Case A: SOC 2 active, ISO 27001 inactive -> plain help is the question description; only SOC 2 clauses show.
  await page.goto("/vendors?vendor=15");
  await page.getByRole("button", { name: "Answer tier questions", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Answer tier questions", exact: true });
  await expect(drawer).toBeVisible();

  for (const question of tiering.questions) {
    const group = drawer.getByRole("radiogroup", { name: question.text });
    await expect(group).toBeVisible();
    await expect(group).toHaveAccessibleDescription(question.help!);
  }
  await expect(drawer.getByText("SOC 2 CC9.2")).toHaveCount(2);
  await expect(drawer.getByText(/ISO\/IEC 27001/)).toHaveCount(0);
  await expectNoViolations(page);

  // Case B: both ISO 27001 and SOC 2 active -> both clause references appear as secondary text.
  packs = [
    makePack("aicpa-soc2-security", "SOC 2 Security (Common Criteria)", "2017", true),
    makePack("iso-iec-27001", "ISO/IEC 27001", "2022", true),
  ];
  await page.reload();
  await page.getByRole("button", { name: "Answer tier questions", exact: true }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("ISO/IEC 27001:2022 A.5.19 and A.5.20; SOC 2 CC9.2")).toBeVisible();
  await expect(drawer.getByText("ISO/IEC 27001:2022 A.5.21 and A.5.22; SOC 2 CC9.2")).toBeVisible();

  // Case C: no active frameworks -> plain help stays, no clause references appear at all.
  packs = [
    makePack("aicpa-soc2-security", "SOC 2 Security (Common Criteria)", "2017", false),
    makePack("iso-iec-27001", "ISO/IEC 27001", "2022", false),
  ];
  await page.reload();
  await page.getByRole("button", { name: "Answer tier questions", exact: true }).click();
  await expect(drawer).toBeVisible();
  for (const question of tiering.questions) {
    await expect(drawer.getByRole("radiogroup", { name: question.text })).toHaveAccessibleDescription(question.help!);
  }
  await expect(drawer.getByText(/ISO\/IEC 27001/)).toHaveCount(0);
  await expect(drawer.getByText(/SOC 2/)).toHaveCount(0);

  // Answering and submitting still works identically.
  await drawer.getByRole("radiogroup", { name: tiering.questions[0]!.text }).getByRole("radio", { name: "Yes", exact: true }).check();
  await drawer.getByRole("radiogroup", { name: tiering.questions[1]!.text }).getByRole("radio", { name: "No", exact: true }).check();
  await drawer.getByRole("button", { name: "Set tier", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toHaveLength(1);
  expect(writes[0]!.answers).toEqual({ system_access: "yes", service_dependency: "no" });
});

test("History shows each changed field once per revision with old and new values and no repeated Was/Now headers", { tag: ["@tablet", "@narrow"] }, async ({ page }) => {
  await routeSession(page);

  const rev2: Vendor = {
    ...cloudHost,
    revision: 2,
    change: "tiered",
    status: "proposed",
    dpaExemptionReason: null,
    approvedOn: null,
    approvedByMemberId: null,
    approvedBy: null,
    lastReviewedOn: null,
    nextReviewOn: null,
    reviewState: "not_scheduled",
    certificateState: "no_certificate",
    certificateName: null,
    certificateExpiresOn: null,
    revisedAt: "2026-12-09T20:30:00Z",
  };
  const rev3: Vendor = {
    ...rev2,
    revision: 3,
    change: "approved",
    status: "approved",
    dpaExemptionReason: "Standard contractual clauses incorporated into enterprise MSA.",
    approvedOn: "2026-12-09",
    approvedByMemberId: priya.id,
    approvedBy: priya,
    nextReviewOn: "2027-12-09",
    reviewState: "upcoming",
    revisedAt: "2026-12-09T21:00:00Z",
  };
  const rev4: Vendor = {
    ...rev3,
    revision: 4,
    change: "in_use",
    status: "in_use",
    revisedAt: "2026-12-09T21:12:00Z",
  };

  await page.route("**/api/vendors/14", (route) => route.fulfill({
    json: {
      access: operator,
      tiering,
      vendor: rev4,
      reviews: [],
      revisions: [rev4, rev3, rev2],
      revisionsNextBefore: null,
    } satisfies VendorDetail,
  }));

  await page.goto("/vendors?vendor=14&tab=history");
  const revisions = page.getByRole("list", { name: "Revisions" }).getByRole("listitem");
  const approvedEntry = revisions.filter({ hasText: "Revision 3" });
  const changesTable = approvedEntry.getByRole("table", { name: "Changes in revision 3" });
  await expect(changesTable).toBeVisible();

  const expectedFields = [
    "Status",
    "Reason there is no data processing agreement",
    "Approved on",
    "Approver",
    "Next review",
  ];
  await expect(changesTable.getByRole("row")).toHaveCount(expectedFields.length + 1);
  for (const label of expectedFields) {
    await expect(approvedEntry.getByText(label, { exact: true }), label).toHaveCount(1);
  }
  await expect(changesTable).toContainText("Proposed");
  await expect(changesTable).toContainText("Approved");
  await expect(changesTable).toContainText("Standard contractual clauses incorporated into enterprise MSA.");
  await expect(changesTable).toContainText("9 Dec 2026");
  await expect(changesTable).toContainText("9 Dec 2027");

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  if (viewportWidth >= 640) {
    // One shared Was/Now column header pair per revision, never repeated per changed field.
    await expect(approvedEntry.getByText("Was", { exact: true })).toHaveCount(1);
    await expect(approvedEntry.getByText("Now", { exact: true })).toHaveCount(1);
    await expect(changesTable.getByRole("columnheader", { name: "Was", exact: true })).toHaveCount(1);
    await expect(changesTable.getByRole("columnheader", { name: "Now", exact: true })).toHaveCount(1);

    // Every Was cell aligns on one vertical x-origin and every Now cell aligns on one vertical x-origin.
    const columnOrigins = await changesTable.evaluate((tableEl) => {
      const rows = [...tableEl.querySelectorAll("tbody tr")];
      const wasX = rows.map((row) => Math.round(row.children[1]!.getBoundingClientRect().left));
      const nowX = rows.map((row) => Math.round(row.children[2]!.getBoundingClientRect().left));
      return { wasX, nowX };
    });
    expect(new Set(columnOrigins.wasX).size).toBe(1);
    expect(new Set(columnOrigins.nowX).size).toBe(1);
  } else {
    // At 360 px there are no repeated Was/Now headers and no horizontal overflow.
    await expect(approvedEntry.getByText("Was", { exact: true })).toHaveCount(0);
    await expect(approvedEntry.getByText("Now", { exact: true })).toHaveCount(0);
    const hasOverflow = await approvedEntry.evaluate((el) => el.scrollWidth > el.clientWidth + 1);
    expect(hasOverflow).toBe(false);
  }

  // Unchanged fields still expand on demand.
  await approvedEntry.getByRole("button", { name: "Show full revision" }).click();
  await expect(approvedEntry.getByRole("term").filter({ hasText: "Country" })).toBeVisible();
  await expectNoViolations(page);
});
