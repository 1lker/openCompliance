import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorPage = components["schemas"]["VendorPage"];
type Tiering = components["schemas"]["Tiering"];

const operator = { workspaceId: "vendor-fixture", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya", "Priya Shah");
const omar = person("omar", "Omar Haddad");
const listPath = /\/api\/vendors(?:\?|$)/;

const tiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
};

const courier: Vendor = {
  id: "12", name: "Courier Mail", service: "Transactional email for receipts", ownerMemberId: priya.id, owner: priya,
  status: "proposed", dataShared: "personal", processingRole: "subprocessor", country: "Ireland",
  contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null, dpaExemptionReason: null,
  tier: "high", tierAnswers: {}, tierAssessedOn: "2026-11-02", lastReviewedOn: null,
  nextReviewOn: null, reviewState: "not_scheduled", certificateState: "no_certificate", certificateName: null,
  certificateExpiresOn: null, approvedOn: null, approvedByMemberId: null, approvedBy: null, approvalConditions: null,
  endedOn: null, dataDisposition: null, dispositionConfirmation: null, change: "tiered", revision: 2,
  legalEntity: null, website: null, trustPageUrl: null, securityPageUrl: null, dpaUrl: null, subprocessorsUrl: null,
  catalogVendorId: null, createdAt: "2026-11-02T09:00:00Z", createdByMemberId: priya.id,
  revisedAt: "2026-11-02T09:05:00Z", revisedByMemberId: priya.id, revisedBy: priya,
};

const payroll: Vendor = {
  ...courier, id: "9", name: "Ledger Payroll", service: "Payroll processing", status: "in_use",
  processingRole: "processor", dpaReference: "DPA-2026-04", dpaSignedOn: "2026-04-01",
  approvedOn: "2026-04-02", approvedByMemberId: priya.id, approvedBy: priya,
  lastReviewedOn: "2025-11-01", nextReviewOn: "2026-11-01", reviewState: "overdue",
  certificateState: "valid", certificateName: "ISO/IEC 27001", certificateExpiresOn: "2027-12-20",
  change: "reviewed", revision: 5,
};

const vault: Vendor = {
  ...courier, id: "7", name: "Docs Vault", service: "Encrypted archive storage", ownerMemberId: omar.id, owner: omar,
  status: "approved", dataShared: "internal", processingRole: "processor", tier: null, tierAnswers: null,
  tierAssessedOn: null, approvedOn: "2026-10-01", approvedByMemberId: priya.id, approvedBy: priya,
  change: "approved", revision: 2,
};

const legacyFax: Vendor = {
  ...courier, id: "4", name: "Legacy Fax", service: "Legacy fax relay", ownerMemberId: omar.id, owner: omar,
  status: "ended", dataShared: "none", processingRole: "none", tier: "low",
  endedOn: "2026-10-15", dataDisposition: "deleted", dispositionConfirmation: "Deletion confirmed.",
  change: "ended", revision: 4,
};

const allVendors = [courier, payroll, vault, legacyFax];

function detailOf(vendor: Vendor): VendorDetail {
  return { access: operator, tiering, vendor, reviews: [], revisions: [vendor], revisionsNextBefore: null };
}

async function routeBase(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs: [] } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: memberPage(operator, [[priya.id, priya.displayName], [omar.id, omar.displayName]]),
  }));
}

/** Answers `/api/vendors` the way the server filters it and records every query sent. */
async function mockFilteredRegister(page: Page, vendors: Vendor[] = allVendors) {
  const queries: URLSearchParams[] = [];
  await routeBase(page);
  await page.route(listPath, (route) => {
    const query = new URL(route.request().url()).searchParams;
    queries.push(query);
    const search = (query.get("search") ?? "").trim().toLowerCase();
    const statuses = query.get("status")?.split(",").filter(Boolean) ?? [];
    const tiers = query.get("tier")?.split(",").filter(Boolean) ?? [];
    const owners = query.get("owner")?.split(",").filter(Boolean) ?? [];
    const matching = vendors.filter((vendor) => {
      if (search && !vendor.name.toLowerCase().includes(search)) return false;
      if (statuses.length > 0 && !statuses.includes(vendor.status)) return false;
      if (tiers.length > 0) {
        const tierKey = vendor.tier ?? "none";
        if (!tiers.includes(tierKey)) return false;
      }
      if (owners.length > 0 && !owners.includes(vendor.ownerMemberId)) return false;
      return true;
    });
    const pageData: VendorPage = {
      access: operator,
      tiering,
      vendors: matching,
      total: matching.length,
      nextBefore: null,
      hasMore: false,
      owners: [omar, priya],
    };
    return route.fulfill({ json: pageData });
  });
  for (const vendor of vendors) {
    await page.route(`**/api/vendors/${vendor.id}`, (route) => route.fulfill({ json: detailOf(vendor) }));
  }
  return queries;
}

test("ignores malformed URL parameters, filters vendors by search, status, tier and owner, keeps filters across reload, and updates the count", async ({ page }) => {
  const queries = await mockFilteredRegister(page);
  await page.goto("/vendors?status=unknown&tier=critical&owner=not%20valid!&before=not-an-id&peek=vendor:bad");
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("row")).toHaveCount(allVendors.length + 1);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const initial = queries.at(-1)!;
  expect(initial.get("status")).toBeNull();
  expect(initial.get("tier")).toBeNull();
  expect(initial.get("owner")).toBeNull();
  expect(initial.get("before")).toBeNull();

  const lists = page.getByRole("navigation", { name: "Vendor lists" });
  await expect(lists.getByRole("link", { name: "All vendors", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(lists.getByRole("link", { name: "Subprocessors", exact: true })).not.toHaveAttribute("aria-current", "page");
  await expect(page.getByText("4 vendors", { exact: true })).toBeVisible();

  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Proposed", exact: true }).click();
  await expect(page).toHaveURL(/status=proposed(&|$)/);
  await page.getByRole("option", { name: "Ended", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/status=proposed(%2C|,)ended/);
  await expect(table.getByRole("row")).toHaveCount(3);
  await expect(page.getByText("2 vendors", { exact: true })).toBeVisible();

  await page.getByRole("combobox", { name: "Owner" }).click();
  await page.getByRole("option", { name: "Omar Haddad", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/owner=omar/);
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(table.getByRole("link", { name: "Legacy Fax" })).toBeVisible();
  await expect(page.getByText("1 vendor", { exact: true })).toBeVisible();

  // Reloading keeps every facet from the URL and re-reads the filtered list.
  await page.reload();
  await expect(page).toHaveURL(/status=proposed(%2C|,)ended/);
  await expect(page).toHaveURL(/owner=omar/);
  await expect(table.getByRole("link", { name: "Legacy Fax" })).toBeVisible();
  expect(queries.at(-1)?.get("status")).toBe("proposed,ended");
  expect(queries.at(-1)?.get("owner")).toBe("omar");

  // Combining a search with no matches offers Clear filters and resets the URL.
  await page.getByRole("searchbox", { name: "Search vendors" }).fill("no-match");
  await expect(page).toHaveURL(/q=no-match/);
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).not.toHaveURL(/status=|owner=|q=/);
  await expect(table.getByRole("row")).toHaveCount(allVendors.length + 1);

  // Filtering by Tier=No tier finds untiered vendors.
  await page.getByRole("combobox", { name: "Tier" }).click();
  await page.getByRole("option", { name: "No tier", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/tier=none/);
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(table.getByRole("link", { name: "Docs Vault" })).toBeVisible();
  expect(queries.at(-1)?.get("tier")).toBe("none");
});

test("vendor title links open a side peek with Open full record, survive reload, close without duplicate history, and link straight to the record below 640 px", async ({ page }) => {
  await mockFilteredRegister(page);

  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible();

  await page.goto("/vendors?status=proposed");
  const link = page.getByRole("table", { name: "Vendors" }).getByRole("link", { name: "Courier Mail" });
  await expect(link).toBeVisible();

  await expect(link).toHaveAttribute("href", "/vendors?status=proposed&peek=vendor%3A12");
  await link.click();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)12/);
  await expect(link).toHaveAttribute("aria-current", "true");

  const peek = page.getByRole("dialog", { name: "Courier Mail" });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open full record" })).toHaveAttribute("href", "/vendors?status=proposed&vendor=12");

  // Browser Back with a peek open closes the peek to the filtered list.
  await page.goBack();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toHaveCount(0);
  await expect(page).toHaveURL(/\/vendors\?status=proposed$/);
  await expect(link).toBeVisible();

  // Reopen the peek; reloading reopens the same peek over the filtered list.
  await link.click();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();

  // Open full record navigates to the record page, and Back returns to the list with the peek open.
  await page.getByRole("dialog", { name: "Courier Mail" }).getByRole("link", { name: "Open full record" }).click();
  await expect(page).toHaveURL(/\/vendors\?status=proposed&vendor=12$/);
  await expect(page.getByRole("heading", { name: "Courier Mail", level: 1 })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();

  // Escape closes the peek without leaving a duplicate list entry: Back returns to Controls.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toHaveCount(0);
  await expect(page).toHaveURL(/\/vendors\?status=proposed$/);
  await expect(page.getByRole("table", { name: "Vendors" }).getByRole("link", { name: "Courier Mail" })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible();

  // The Close button also closes an in-app peek without duplicating the list entry.
  await page.goto("/vendors?status=proposed");
  await expect(link).toBeVisible();
  await link.click();
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Close" }).click();
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/vendors\?status=proposed$/);
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);

  // Closing a directly opened peek (with no in-app list behind it) returns to the filtered list without leaving the app.
  await page.goto("/vendors?status=proposed&peek=vendor%3A12");
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/vendors\?status=proposed$/);
  await expect(link).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);

  // Below 640 px a heavy record title links straight to its page; direct peek links still open the peek
  // and close back to the filtered list without leaving the app.
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/vendors?status=proposed");
  await expect(link).toBeVisible();
  await expect(link).toHaveAttribute("href", "/vendors?status=proposed&vendor=12");
  await link.click();
  await expect(page).toHaveURL(/\/vendors\?status=proposed&vendor=12$/);
  await expect(page.getByRole("heading", { name: "Courier Mail", level: 1 })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toHaveCount(0);

  await page.goto("/vendors?status=proposed&peek=vendor%3A12");
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open full record" })).toHaveAttribute("href", "/vendors?status=proposed&vendor=12");
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/vendors\?status=proposed$/);
  await expect(link).toBeVisible();
});

test("J and K step the side peek through adjacent vendors, update the address, and keep one Back step to the list", async ({ page }) => {
  await mockFilteredRegister(page);

  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible();

  await page.goto("/vendors");
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("link", { name: "Courier Mail" })).toBeVisible();

  await table.getByRole("link", { name: "Courier Mail" }).click();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)12/);

  await page.keyboard.press("j");
  await expect(page.getByRole("dialog", { name: "Ledger Payroll" })).toBeVisible();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)9/);

  await page.keyboard.press("j");
  await expect(page.getByRole("dialog", { name: "Docs Vault" })).toBeVisible();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)7/);

  await page.keyboard.press("k");
  await expect(page.getByRole("dialog", { name: "Ledger Payroll" })).toBeVisible();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)9/);

  await page.keyboard.press("k");
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)12/);

  // Stepping replaces the peek history entry, so Back closes the peek straight to the list.
  await page.keyboard.press("j");
  await expect(page.getByRole("dialog", { name: "Ledger Payroll" })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/vendors$/);

  // Closing with Escape after stepping also leaves no duplicate list entry before Controls.
  await table.getByRole("link", { name: "Courier Mail" }).click();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();
  await page.keyboard.press("j");
  await expect(page.getByRole("dialog", { name: "Ledger Payroll" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/vendors$/);
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
});

test("keeps one page heading and waits for session verification before fetching a vendor record on Open full record", async ({ page }) => {
  await mockFilteredRegister(page);

  let completedSessions = 0;
  let holdNextSession = false;
  let releaseSession!: () => void;
  const pendingSession = new Promise<void>((resolve) => { releaseSession = resolve; });
  let markSessionHeld!: () => void;
  const sessionHeld = new Promise<void>((resolve) => { markSessionHeld = resolve; });
  await page.route("**/api/session", async (route) => {
    if (holdNextSession) {
      holdNextSession = false;
      markSessionHeld();
      await pendingSession;
    }
    await route.fulfill({ json: operator });
    completedSessions += 1;
  });

  let detailRequests = 0;
  await page.route("**/api/vendors/9", (route) => {
    detailRequests += 1;
    return route.fulfill({ json: detailOf(payroll) });
  });

  await page.goto("/vendors");
  const table = page.getByRole("table", { name: "Vendors" });
  const payrollLink = table.getByRole("link", { name: "Ledger Payroll" });
  await expect(payrollLink).toBeVisible();
  await expect.poll(() => completedSessions).toBeGreaterThanOrEqual(1);

  // Filter and tab updates inside the list stay settled without re-verifying the session or remounting VendorList.
  const sessionsBeforeFilters = completedSessions;
  const searchbox = page.getByRole("searchbox", { name: "Search vendors" });
  await searchbox.focus();
  await page.keyboard.type("Ledger");
  await expect(searchbox).toHaveValue("Ledger");
  await expect(searchbox).toBeFocused();
  await expect(page).toHaveURL(/q=Ledger/);
  await page.getByRole("navigation", { name: "Vendor lists" }).getByRole("link", { name: "Subprocessors", exact: true }).click();
  await expect(page).toHaveURL(/list=subprocessors/);
  await expect(page.getByRole("combobox", { name: "Status" })).toHaveCount(0);
  await page.getByRole("navigation", { name: "Vendor lists" }).getByRole("link", { name: "All vendors", exact: true }).click();
  await expect(page.getByRole("combobox", { name: "Status" })).toBeVisible();
  await searchbox.fill("");
  await expect(payrollLink).toBeVisible();
  expect(completedSessions).toBe(sessionsBeforeFilters);

  const headings = page.getByRole("heading", { level: 1 });
  const sessionsBeforePeek = completedSessions;
  await payrollLink.click();
  const peek = page.getByRole("dialog", { name: "Ledger Payroll" });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("term").filter({ hasText: /^Reviews$/ })).toBeVisible();
  await expect(peek.getByRole("button", { name: "More actions for Ledger Payroll" })).toBeVisible();
  await expect.poll(() => completedSessions).toBeGreaterThan(sessionsBeforePeek);

  const detailBeforeOpen = detailRequests;
  holdNextSession = true;
  await peek.getByRole("link", { name: "Open full record" }).click();

  try {
    await sessionHeld;
    await expect(page).toHaveURL(/\/vendors\?vendor=9$/);
    await expect(headings).toHaveCount(1);
    await expect(headings).toHaveText(["Vendors"]);
    expect(detailRequests).toBe(detailBeforeOpen);
  } finally {
    releaseSession();
  }
  await expect(headings).toHaveText(["Ledger Payroll"]);
  await expect(headings).toHaveCount(1);
  await expect.poll(() => detailRequests).toBe(detailBeforeOpen + 1);
});

test("pages with Pagination using getPageHref links and offers a first-page link on empty later pages", async ({ page }) => {
  await routeBase(page);
  const queries: URLSearchParams[] = [];
  let emptySecondPage = false;
  await page.route(listPath, (route) => {
    const query = new URL(route.request().url()).searchParams;
    queries.push(query);
    const before = query.get("before");
    if (before === "9") {
      return route.fulfill({
        json: {
          access: operator, tiering, vendors: emptySecondPage ? [] : [vault],
          total: 35, nextBefore: null, hasMore: false, owners: [omar, priya],
        } satisfies VendorPage,
      });
    }
    return route.fulfill({
      json: {
        access: operator, tiering, vendors: [courier, payroll],
        total: 35, nextBefore: "9", hasMore: true, owners: [omar, priya],
      } satisfies VendorPage,
    });
  });

  await page.goto("/vendors?status=in_use");
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("link", { name: "Courier Mail" })).toBeVisible();

  const nav = page.getByRole("navigation", { name: "Vendor pages" });
  const next = nav.getByRole("link", { name: /next/i });
  await expect(next).toHaveAttribute("href", "/vendors?status=in_use&before=9");
  await next.click();
  await expect(page).toHaveURL(/status=in_use&before=9/);
  await expect(table.getByRole("link", { name: "Docs Vault" })).toBeVisible();
  expect(queries.at(-1)?.get("before")).toBe("9");

  const previous = nav.getByRole("link", { name: /previous/i });
  await expect(previous).toHaveAttribute("href", "/vendors?status=in_use");
  await previous.click();
  await expect(page).toHaveURL(/\/vendors\?status=in_use$/);
  await expect(table.getByRole("link", { name: "Courier Mail" })).toBeVisible();

  // An empty later page leads back to the first page by link.
  emptySecondPage = true;
  await page.goto("/vendors?status=in_use&before=9");
  await expect(page.getByRole("link", { name: "Go to the first page", exact: true }))
    .toHaveAttribute("href", "/vendors?status=in_use");
});

test("Retry keeps previously loaded vendor rows visible when a refresh fails and recovers on retry", async ({ page }) => {
  await routeBase(page);
  let fail = false;
  await page.route(listPath, (route) => {
    if (fail) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({
      json: {
        access: operator, tiering, vendors: [courier, payroll],
        total: 2, nextBefore: null, hasMore: false, owners: [priya],
      } satisfies VendorPage,
    });
  });

  await page.goto("/vendors");
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("link", { name: "Courier Mail" })).toBeVisible();
  await expect(table.getByRole("link", { name: "Ledger Payroll" })).toBeVisible();

  fail = true;
  await page.getByRole("searchbox", { name: "Search vendors" }).fill("Courier");
  const alert = page.getByRole("alert").filter({ hasText: /\S/ });
  await expect(alert).toBeVisible();
  const retry = page.getByRole("main").getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  // Loaded rows stay visible under the failure banner.
  await expect(table.getByRole("link", { name: "Courier Mail" })).toBeVisible();
  await expect(table.getByRole("link", { name: "Ledger Payroll" })).toBeVisible();

  fail = false;
  await retry.click();
  await expect(alert).toHaveCount(0);
  await expect(table.getByRole("link", { name: "Courier Mail" })).toBeVisible();
});

test("opening a listed vendor whose detail returns 404 shows Vendor not found without stale summary facts or actions", async ({ page }) => {
  await mockFilteredRegister(page);
  await page.route("**/api/vendors/9", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/vendors");
  await page.getByRole("table", { name: "Vendors" }).getByRole("link", { name: "Ledger Payroll" }).click();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)9/);

  const peek = page.getByRole("dialog");
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("heading", { name: "Vendor not found" })).toBeVisible();
  await expect(peek.getByRole("term")).toHaveCount(0);
  await expect(peek.getByText(payroll.service)).toHaveCount(0);
  await expect(peek.getByRole("link", { name: "Open full record" })).toHaveCount(0);
  await expect(peek.getByRole("button", { name: "Record review" })).toHaveCount(0);

  // Direct peek URL for a missing vendor also shows Vendor not found with no actions.
  await page.goto("/vendors?peek=vendor%3A999");
  await expect(peek.getByRole("heading", { name: "Vendor not found" })).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open full record" })).toHaveCount(0);
});

test("a peek whose detail read fails with 500 shows a retryable error banner and recovers on Retry", async ({ page }) => {
  await mockFilteredRegister(page);
  let detailFails = true;
  let detailCalls = 0;
  await page.route("**/api/vendors/9", (route) => {
    detailCalls += 1;
    if (detailFails) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: detailOf(payroll) });
  });

  await page.goto("/vendors");
  await page.getByRole("table", { name: "Vendors" }).getByRole("link", { name: "Ledger Payroll" }).click();

  const peek = page.getByRole("dialog", { name: "Ledger Payroll" });
  await expect(peek).toBeVisible();
  const alert = peek.getByRole("alert").filter({ hasText: /\S/ });
  await expect(alert).toBeVisible();
  const retry = peek.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(peek.getByRole("button", { name: "Record review", exact: true })).toHaveCount(0);

  const callsBeforeRetry = detailCalls;
  detailFails = false;
  await retry.click();
  await expect(alert).toHaveCount(0);
  await expect(peek.getByRole("term").filter({ hasText: /^Reviews$/ })).toBeVisible();
  await expect(peek.getByRole("button", { name: "Record review", exact: true })).toBeVisible();
  expect(detailCalls).toBeGreaterThan(callsBeforeRetry);

  // Direct peek URL without a list summary also shows the error banner on 500 and recovers on Retry.
  detailFails = true;
  await page.route(listPath, (route) => route.fulfill({
    json: { access: operator, tiering, vendors: [courier], total: 1, nextBefore: null, hasMore: false, owners: [priya] } satisfies VendorPage,
  }));
  await page.goto("/vendors?peek=vendor%3A9");
  const directPeek = page.getByRole("dialog");
  await expect(directPeek.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(directPeek.getByRole("link", { name: "Open full record" })).toHaveCount(0);

  const directCallsBeforeRetry = detailCalls;
  detailFails = false;
  await directPeek.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(directPeek.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.getByRole("dialog", { name: "Ledger Payroll" })).toBeVisible();
  await expect(directPeek.getByRole("link", { name: "Open full record" })).toBeVisible();
  await expect(directPeek.getByRole("button", { name: "Record review", exact: true })).toBeVisible();
  expect(detailCalls).toBeGreaterThan(directCallsBeforeRetry);
});

test("switching vendors while the side peek stays open moves focus to the new heading, and J/K still steps past a missing vendor", async ({ page }) => {
  await mockFilteredRegister(page);

  await page.goto("/vendors");
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("link", { name: "Courier Mail" })).toBeVisible();

  // Open vendor A, then click vendor B in the register while the non-modal peek stays mounted:
  // focus must move from the table link behind the drawer to vendor B's heading.
  await table.getByRole("link", { name: "Courier Mail" }).click();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();

  await table.getByRole("link", { name: "Ledger Payroll" }).click();
  const payrollPeek = page.getByRole("dialog", { name: "Ledger Payroll" });
  await expect(payrollPeek).toBeVisible();
  await expect(payrollPeek.getByRole("heading", { name: "Ledger Payroll" })).toBeFocused();

  // Stepping via the Next button onto the final vendor disables Next; focus must land on the new heading.
  await payrollPeek.getByRole("button", { name: "Next" }).click();
  const vaultPeek = page.getByRole("dialog", { name: "Docs Vault" });
  await expect(vaultPeek).toBeVisible();
  await vaultPeek.getByRole("button", { name: "Next" }).click();
  const lastPeek = page.getByRole("dialog", { name: "Legacy Fax" });
  await expect(lastPeek).toBeVisible();
  await expect(lastPeek.getByRole("button", { name: "Next" })).toBeDisabled();
  await expect(lastPeek.getByRole("heading", { name: "Legacy Fax" })).toBeFocused();

  // A listed vendor whose detail returns 404 still permits J/K stepping to its neighbors.
  await page.route("**/api/vendors/9", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/vendors");
  await table.getByRole("link", { name: "Courier Mail" }).click();
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();

  await page.keyboard.press("j");
  const missingPeek = page.getByRole("dialog");
  await expect(missingPeek.getByRole("heading", { name: "Vendor not found" })).toBeVisible();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)9/);

  await page.keyboard.press("j");
  await expect(page.getByRole("dialog", { name: "Docs Vault" })).toBeVisible();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)7/);

  await page.keyboard.press("k");
  await expect(page.getByRole("dialog").getByRole("heading", { name: "Vendor not found" })).toBeVisible();
  await page.keyboard.press("k");
  await expect(page.getByRole("dialog", { name: "Courier Mail" })).toBeVisible();
  await expect(page).toHaveURL(/peek=vendor(%3A|:)12/);
});

test("orders vendors on the server from the sort menu, keeps the order in the address, and pages a sorted list by page number", async ({ page }) => {
  await routeBase(page);
  const queries: URLSearchParams[] = [];
  await page.route(listPath, (route) => {
    const query = new URL(route.request().url()).searchParams;
    queries.push(query);
    const sorted = query.get("sort") === "name_asc";
    const secondPage = query.get("page") === "2";
    const vendors = secondPage ? [vault] : sorted ? [courier, payroll] : [payroll, courier];
    return route.fulfill({
      json: {
        access: operator, tiering, vendors, total: 35,
        nextBefore: sorted ? null : "12", hasMore: !secondPage, owners: [omar, priya],
      } satisfies VendorPage,
    });
  });

  await page.goto("/vendors?status=in_use");
  const table = page.getByRole("table", { name: "Vendors" });
  await expect(table.getByRole("link", { name: "Courier Mail" })).toBeVisible();

  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Name (A–Z)", exact: true }).click();
  await expect(page).toHaveURL(/\/vendors\?status=in_use&sort=name_asc$/);
  expect(queries.at(-1)?.get("sort")).toBe("name_asc");
  expect(queries.at(-1)?.get("status")).toBe("in_use");
  await expect(page.getByRole("button", { name: "Sort: Name (A–Z)", exact: true })).toBeVisible();

  const nav = page.getByRole("navigation", { name: "Vendor pages" });
  const next = nav.getByRole("link", { name: /next/i });
  await expect(next).toHaveAttribute("href", "/vendors?status=in_use&sort=name_asc&page=2");
  await next.click();
  await expect(table.getByRole("link", { name: "Docs Vault" })).toBeVisible();
  expect(queries.at(-1)?.get("page")).toBe("2");
  expect(queries.at(-1)?.get("before")).toBeNull();

  // The order survives a reload, and newest first leaves the address without an order or page.
  await page.reload();
  await expect(table.getByRole("link", { name: "Docs Vault" })).toBeVisible();
  expect(queries.at(-1)?.get("sort")).toBe("name_asc");
  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Newest first", exact: true }).click();
  await expect(page).toHaveURL(/\/vendors\?status=in_use$/);
  await expect(table.getByRole("link", { name: "Ledger Payroll" })).toBeVisible();
  expect(queries.at(-1)?.get("sort")).toBeNull();
  expect(queries.at(-1)?.get("page")).toBeNull();
});

test("an operator reassigns the selected vendors in one batch and is told which ended or already-owned vendors were left unchanged", async ({ page }) => {
  let vendors = [...allVendors];
  await mockFilteredRegister(page, vendors);
  await page.unroute(listPath);
  await page.route(listPath, (route) => route.fulfill({
    json: { access: operator, tiering, vendors, total: vendors.length, nextBefore: null, hasMore: false, owners: [omar, priya] } satisfies VendorPage,
  }));
  const writes: unknown[] = [];
  await page.route("**/api/vendors/reassign-owner", (route) => {
    writes.push(route.request().postDataJSON());
    vendors = vendors.map((vendor) => (vendor.id === courier.id || vendor.id === payroll.id
      ? { ...vendor, ownerMemberId: omar.id, owner: omar }
      : vendor));
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        updated: [{ id: courier.id }, { id: payroll.id }],
        skipped: [{ id: vault.id, reason: "unchanged" }, { id: legacyFax.id, reason: "ended" }],
      },
    });
  });

  await page.goto("/vendors");
  const table = page.getByRole("table", { name: "Vendors" });
  for (const vendor of allVendors) await table.getByRole("checkbox", { name: vendor.name }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected vendors" });
  await toolbar.getByRole("button", { name: "Reassign owner", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: "Reassign vendor owner" });
  const submit = dialog.getByRole("button", { name: "Reassign 4 vendors", exact: true });
  await expect(submit).toBeDisabled();
  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();
  await submit.click();

  await expect(dialog).toHaveCount(0);
  await expect(toolbar).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^vendor-owner/),
    vendorIds: [courier.id, payroll.id, vault.id, legacyFax.id],
    ownerMemberId: omar.id,
  }]);
  await expect(table.getByRole("row").filter({ hasText: courier.name })).toContainText(omar.displayName);
  const notice = page.getByRole("status").filter({ hasText: vault.name });
  await expect(notice).toContainText(legacyFax.name);
  await expect(notice).not.toContainText(courier.name);
});
