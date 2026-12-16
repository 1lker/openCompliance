import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Vulnerability, VulnerabilityDetail, VulnerabilitySummary } from "../src/vulnerabilities/types";
import { revealFilterCombobox } from "./support/filterBar";
import { person } from "./support/people";
import { settleReads } from "./support/settledReads";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "lena-fischer", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "marco-alvarez", role: "participant" } satisfies WorkspaceAccess;

const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

function makeVulnerability(overrides: Partial<Vulnerability> = {}): Vulnerability {
  return {
    id: "101",
    source: "scanner_import",
    title: "OpenSSL TLS heap overflow in payments gateway",
    description: "Scanner detected an unpatched OpenSSL library on the payments gateway container image.",
    affectedScopeId: "12",
    affectedScope: { id: "12", kind: "system", name: "Payments API" },
    severity: "high",
    severityScale: "cvss_v3",
    cvssScore: 8.1,
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    foundAt: "2026-11-01",
    dueDate: "2026-12-01",
    policyDaysAtRecording: 30,
    ownerMemberId: priya.id,
    owner: priya,
    ownerActive: true,
    status: "open",
    timeliness: "open_past_due",
    closedTimeliness: null,
    everClosedLate: false,
    closedAt: null,
    closedByMemberId: null,
    closedBy: null,
    closureEvidenceNote: null,
    closureEvidenceReference: null,
    closureEvidenceDocumentId: null,
    closureEvidenceDocumentTitle: null,
    closureScanBatchId: null,
    references: ["CVE-2026-41001", "https://advisories.example.test/CVE-2026-41001"],
    scannerName: "Trivy",
    externalKey: "trivy:payments-api:CVE-2026-41001",
    importBatchId: "batch-7",
    acceptance: null,
    acceptanceExpired: false,
    falsePositiveProposal: null,
    createdAt: "2026-11-01T09:00:00Z",
    createdByMemberId: priya.id,
    createdBy: priya,
    updatedAt: "2026-11-01T09:00:00Z",
    updatedByMemberId: priya.id,
    updatedBy: priya,
    ...overrides,
  };
}

const openPastDueFinding = makeVulnerability();
const fixedLateFinding = makeVulnerability({
  id: "102",
  source: "penetration_test",
  title: "Missing CSRF token on billing settings endpoint",
  severity: "medium",
  cvssScore: 6.4,
  foundAt: "2026-08-01",
  dueDate: "2026-10-30",
  policyDaysAtRecording: 90,
  ownerMemberId: omar.id,
  owner: omar,
  status: "fixed",
  timeliness: "late",
  closedTimeliness: "late",
  everClosedLate: true,
  closedAt: "2026-11-05T14:30:00Z",
  closedByMemberId: omar.id,
  closedBy: omar,
  closureEvidenceNote: "Enabled double-submit CSRF token validation and verified in retest.",
  closureEvidenceReference: "PR #884",
  scannerName: null,
  externalKey: null,
  importBatchId: null,
});
const pageTwoFinding = makeVulnerability({
  id: "99",
  source: "manual",
  title: "Legacy TLS 1.1 cipher suite enabled on staging load balancer",
  severity: "low",
  severityScale: "qualitative",
  cvssScore: null,
  cvssVector: null,
  foundAt: "2026-11-15",
  dueDate: "2027-05-14",
  policyDaysAtRecording: 180,
  status: "in_progress",
  timeliness: "within_deadline",
  scannerName: null,
  externalKey: null,
});

const defaultSummary: VulnerabilitySummary = {
  total: 3,
  open: 1,
  inProgress: 1,
  openPastDue: 1,
  fixedOnTime: 0,
  fixedLate: 1,
  accepted: 0,
  falsePositive: 0,
};

const emptySummary: VulnerabilitySummary = {
  total: 0,
  open: 0,
  inProgress: 0,
  openPastDue: 0,
  fixedOnTime: 0,
  fixedLate: 0,
  accepted: 0,
  falsePositive: 0,
};

function makeDetail(
  access: WorkspaceAccess,
  vulnerability: Vulnerability,
  overrides: Partial<VulnerabilityDetail> = {},
): VulnerabilityDetail {
  return {
    access,
    vulnerability,
    acceptances: [],
    falsePositiveProposals: [],
    history: [
      {
        id: "h-2",
        kind: vulnerability.status === "fixed" ? "fixed" : "created",
        summary: vulnerability.status === "fixed" ? "Marked fixed after policy deadline." : "Recorded from scanner import.",
        actorMemberId: vulnerability.updatedByMemberId,
        actor: vulnerability.updatedBy,
        recordedAt: vulnerability.updatedAt,
      },
    ],
    historyNextBefore: null,
    reviewerSelections: access.role === "operator"
      ? [{
        engagementId: "eng-1",
        engagementTitle: "SOC 2 Type II 2026",
        selectedAt: "2026-11-10T10:00:00Z",
        selectedByMemberId: priya.id,
        selectedBy: priya,
      }]
      : [],
    ...overrides,
  };
}

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
}

test("persists URL search, facet, and period filters in API requests and clears them back to the full list", async ({ page }) => {
  await mockSession(page, () => operator);
  const queries: URLSearchParams[] = [];
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    queries.push(params);
    const items = params.get("timeliness") === "late"
      ? [fixedLateFinding]
      : params.get("severity") === "high" || params.get("timeliness") === "open_past_due"
        ? [openPastDueFinding]
        : [openPastDueFinding, fixedLateFinding];
    return route.fulfill({
      json: { access: operator, vulnerabilities: items, nextBefore: null, summary: defaultSummary },
    });
  });

  await page.goto("/vulnerabilities?severity=high&status=open&foundFrom=2026-11-01&foundTo=2026-11-30&q=openssl");
  const table = page.getByRole("table", { name: "Vulnerabilities" });
  await expect(table).toContainText(openPastDueFinding.title);
  await expect(table).not.toContainText(fixedLateFinding.title);

  expect(queries[0]?.get("severity")).toBe("high");
  expect(queries[0]?.get("status")).toBe("open");
  expect(queries[0]?.get("foundFrom")).toBe("2026-11-01");
  expect(queries[0]?.get("foundTo")).toBe("2026-11-30");
  expect(queries[0]?.get("q")).toBe("openssl");

  // Without a status filter the register is in sections: the past-due one open, the fixed one folded.
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities$/);
  const pastDue = page.getByRole("table", { name: "Past due" });
  await expect(pastDue).toContainText(openPastDueFinding.title);
  await expect(page.getByRole("button", { name: "Fixed 1", exact: true })).toHaveAttribute("aria-expanded", "false");

  // The open-past-due count beside the list's count filters the register via the URL.
  await page.getByRole("link", { name: "1 open past due", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?timeliness=open_past_due$/);
  await expect(table).toContainText(openPastDueFinding.title);
  await expect(table).not.toContainText(fixedLateFinding.title);
  await expect(page.getByRole("link", { name: "1 open past due", exact: true })).toHaveCount(0);

  // Interactive filter controls narrow the populated register.
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities$/);
  await expect(pastDue).toContainText(openPastDueFinding.title);
  await expect(page.getByRole("button", { name: "Fixed 1", exact: true })).toBeVisible();

  const severityCombo = await revealFilterCombobox(page, "Severity");
  await severityCombo.click();
  await page.getByRole("option", { name: "High", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?severity=high$/);
  await expect(pastDue).toContainText(openPastDueFinding.title);
  await expect(page.getByRole("button", { name: /^Fixed/ })).toHaveCount(0);
});

test("counts a set Found date on the Filters button and shows both date fields in the Filters popover", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, vulnerabilities: [openPastDueFinding], nextBefore: null, summary: defaultSummary },
    }),
  );

  await page.goto("/vulnerabilities?foundFrom=2026-12-01");
  await expect(page.getByRole("table", { name: "Past due" })).toContainText(openPastDueFinding.title);

  const toolbar = page.getByRole("search", { name: "Filter vulnerabilities" });
  const filters = toolbar.getByRole("button", { name: "Filters (1)", exact: true });
  await expect(filters).toBeVisible();
  await expect(filters).toHaveAttribute("data-active", "true");

  // The date fields sit in the Filters popover itself, not behind a second "Found date" popover.
  await expect(page.getByRole("button", { name: /^Found date/ })).toHaveCount(0);
  await filters.click();
  await expect(page.getByLabel("Found from (UTC)", { exact: true })).toHaveValue("1 Dec 2026");
  await expect(page.getByLabel("Found to (UTC)", { exact: true })).toBeVisible();
});

test(
  "hides filters and zero counts on an empty register, links scanner connectors, and opens Deadline policy from the header menu",
  async ({ page }) => {
    await mockSession(page, () => operator);
    let phase: "initial_empty" | "clear_filters_pending_then_fail" | "populated_ready" = "initial_empty";
    let policyRequests = 0;

    let markInitialRequested!: () => void;
    const initialListRequested = new Promise<void>((resolve) => {
      markInitialRequested = resolve;
    });
    let releaseInitialList!: () => void;
    const initialListGate = new Promise<void>((resolve) => {
      releaseInitialList = resolve;
    });

    let markUnfilteredRequested!: () => void;
    const unfilteredRequested = new Promise<void>((resolve) => {
      markUnfilteredRequested = resolve;
    });
    let releaseUnfiltered!: () => void;
    const unfilteredGate = new Promise<void>((resolve) => {
      releaseUnfiltered = resolve;
    });

    await page.route(/\/api\/vulnerabilities\/policy(?:\?|$)/, (route) => {
      policyRequests += 1;
      return route.fulfill({
        json: {
          access: operator,
          policy: {
            criticalDays: 30,
            highDays: 30,
            mediumDays: 90,
            lowDays: 180,
            defaultSeverityScale: "cvss_v3",
            closeMissingOnCompleteScan: false,
            isDefault: true,
            defaultSourceCitation: "FedRAMP POA&M (Critical 30d, High 30d, Medium 90d, Low 180d)",
            updatedAt: null,
            updatedByMemberId: null,
            updatedBy: null,
          },
        },
      });
    });

    await page.route(/\/api\/vulnerabilities(?:\?|$)/, async (route) => {
      const params = new URL(route.request().url()).searchParams;
      if (phase === "initial_empty") {
        markInitialRequested();
        await initialListGate;
        return route.fulfill({
          json: {
            access: operator,
            vulnerabilities: [],
            nextBefore: null,
            summary: emptySummary,
          },
        });
      }
      if (params.get("foundFrom") === "2026-12-01") {
        return route.fulfill({
          json: {
            access: operator,
            vulnerabilities: [],
            nextBefore: null,
            summary: emptySummary,
          },
        });
      }
      if (phase === "clear_filters_pending_then_fail") {
        markUnfilteredRequested();
        await unfilteredGate;
        return route.fulfill({ status: 500, json: { error: "database_unavailable" } });
      }
      return route.fulfill({
        json: {
          access: operator,
          vulnerabilities: [openPastDueFinding],
          nextBefore: null,
          summary: defaultSummary,
        },
      });
    });

    await page.goto("/vulnerabilities");
    await initialListRequested;
    await expect(page.getByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeVisible();

    // While the first list request is in flight, loading state is shown without flashing filters, zero counts, or empty-register actions.
    const loadingList = page.getByRole("status").filter({ hasText: "Loading vulnerabilities" });
    await expect(loadingList).toHaveCount(1);
    await expect(page.locator('[aria-busy="true"][aria-label="Loading vulnerabilities"]')).toBeVisible();
    await expect(page.getByRole("searchbox")).toHaveCount(0);
    await expect(page.getByRole("combobox")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^(Found date|Filters)/ })).toHaveCount(0);
    await expect(page.getByRole("link", { name: /^Open:/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Deadline policy", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "No vulnerabilities recorded" })).toHaveCount(0);
    expect(policyRequests).toBe(0);

    // Release the empty response and wait for it to settle before asserting empty-register state.
    const emptyResponse = page.waitForResponse((res) =>
      /\/api\/vulnerabilities(?:\?|$)/.test(res.url()) && res.request().method() === "GET",
    );
    releaseInitialList();
    await emptyResponse;
    await expect(loadingList).toHaveCount(0);

    // Settled empty register hides search, facet selectors, date filter, and does not repeat Deadline policy.
    await expect(page.getByRole("search", { name: "Filter vulnerabilities" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Deadline policy", exact: true })).toHaveCount(0);
    await expect(page.getByRole("searchbox")).toHaveCount(0);
    await expect(page.getByRole("combobox")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^(Found date|Filters)/ })).toHaveCount(0);
    await expect(page.getByRole("link", { name: /^Open:/ })).toHaveCount(0);

    // Empty state links directly to scanner connectors; Add vulnerability stays the one header action.
    const emptyMain = page.getByRole("main");
    await expect(page.getByRole("button", { name: "Add vulnerability", exact: true })).toHaveCount(1);
    await expect(emptyMain.getByRole("link", { name: "Snyk", exact: true })).toHaveAttribute("href", "/snyk");
    await expect(emptyMain.getByRole("link", { name: "CrowdStrike Falcon", exact: true })).toHaveAttribute("href", "/crowdstrike-falcon");
    await expect(emptyMain.getByRole("link", { name: "Defender for Endpoint", exact: true })).toHaveAttribute("href", "/microsoft-defender-endpoint");

    // Header actions keep desktop DOM order, and the overflow menu lazily loads and opens Deadline policy by keyboard.
    const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
    await expect.poll(() =>
      header.locator("button, a[href]").evaluateAll((controls) => controls
        .filter((control) => !control.closest("nav") && control.checkVisibility({ visibilityProperty: true }))
        .map((control) => control.textContent?.trim() || (control.getAttribute("aria-label") ?? ""))),
    ).toEqual(["More vulnerability register actions", "Add vulnerability"]);

    expect(policyRequests).toBe(0);
    const policyResponse = page.waitForResponse((res) => /\/api\/vulnerabilities\/policy(?:\?|$)/.test(res.url()));
    const moreActions = header.getByRole("button", { name: "More vulnerability register actions", exact: true });
    await moreActions.focus();
    await page.keyboard.press("Enter");
    const policyMenuItem = page.getByRole("menuitem", { name: "Deadline policy", exact: true });
    await expect(policyMenuItem).toBeVisible();
    await policyMenuItem.press("Enter");
    await policyResponse;
    expect(policyRequests).toBe(1);
    const policyDrawer = page.getByRole("dialog", { name: "Deadline policy" });
    await expect(policyDrawer).toBeVisible();
    await expect(policyDrawer.getByRole("textbox", { name: /^Critical severity \(days\)/ })).toHaveValue("30");
    await expect(policyDrawer.getByRole("textbox", { name: /^High severity \(days\)/ })).toHaveValue("30");
    await expect(policyDrawer.getByRole("button", { name: "Save policy", exact: true })).toBeEnabled();
    await page.keyboard.press("Escape");
    await expect(policyDrawer).toHaveCount(0);

    // Found-date filtered-to-zero (summary.total === 0) keeps filters and Clear filters visible, and clearing never flashes or sticks on empty.
    phase = "clear_filters_pending_then_fail";
    const dateFilteredResponse = page.waitForResponse((res) =>
      /\/api\/vulnerabilities(?:\?|$)/.test(res.url()) && new URL(res.url()).searchParams.get("foundFrom") === "2026-12-01",
    );
    await page.goto("/vulnerabilities?foundFrom=2026-12-01");
    await dateFilteredResponse;
    await expect(loadingList).toHaveCount(0);
    await expect(page.getByRole("search", { name: "Filter vulnerabilities" })).toBeVisible();
    await expect(page.getByRole("searchbox")).toBeVisible();
    const clearFiltersButton = page.getByRole("button", { name: "Clear filters", exact: true }).first();
    await expect(clearFiltersButton).toBeVisible();
    await expect(page.getByRole("button", { name: "Deadline policy", exact: true })).toHaveCount(0);

    await clearFiltersButton.click();
    await unfilteredRequested;
    await expect(page).toHaveURL(/\/vulnerabilities$/);
    await expect(loadingList).toHaveCount(1);
    await expect(page.getByRole("searchbox")).toBeVisible();
    await expect(page.getByRole("search", { name: "Filter vulnerabilities" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Deadline policy", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "No vulnerabilities recorded" })).toHaveCount(0);

    const failedUnfiltered = page.waitForResponse((res) =>
      /\/api\/vulnerabilities(?:\?|$)/.test(res.url()) && !new URL(res.url()).searchParams.has("foundFrom"),
    );
    releaseUnfiltered();
    await failedUnfiltered;
    const retryButton = page.getByRole("button", { name: "Retry", exact: true });
    await expect(retryButton).toBeVisible();
    await expect(page.getByRole("searchbox")).toBeVisible();
    await expect(page.getByRole("search", { name: "Filter vulnerabilities" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Deadline policy", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "No vulnerabilities recorded" })).toHaveCount(0);

    phase = "populated_ready";
    await retryButton.click();
    await expect(page.getByRole("table", { name: "Past due" })).toContainText(openPastDueFinding.title);
    await expect(retryButton).toHaveCount(0);
  },
);

test("pages a status-filtered list forward and backward with URL cursors and keeps loaded rows visible on Retry failure", async ({ page }) => {
  await mockSession(page, () => operator);
  let failPageTwo = true;
  let pageTwoMissing = false;
  let pageTwoAttempts = 0;
  let reads: Array<string | null> = [];

  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before);
    if (!before) {
      return route.fulfill({
        json: {
          access: operator,
          vulnerabilities: [openPastDueFinding, fixedLateFinding],
          nextBefore: fixedLateFinding.id,
          summary: defaultSummary,
        },
      });
    }
    if (before === "1") {
      return route.fulfill({
        json: {
          access: operator,
          vulnerabilities: [],
          nextBefore: null,
          summary: emptySummary,
        },
      });
    }
    pageTwoAttempts += 1;
    if (pageTwoMissing) return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (failPageTwo) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        vulnerabilities: [pageTwoFinding],
        nextBefore: null,
        summary: defaultSummary,
      },
    });
  });

  // A status filter shows one list, which pages; without one, each section shows its first rows.
  await page.goto("/vulnerabilities?status=open");
  const table = page.getByRole("table", { name: "Vulnerabilities" });
  await expect(table).toContainText(openPastDueFinding.title);
  await expect(table).toContainText(fixedLateFinding.title);

  const nextLink = page.getByRole("link", { name: "Next page" });
  await expect(nextLink).toHaveAttribute("href", `/vulnerabilities?status=open&before=${fixedLateFinding.id}&page=2`);
  await nextLink.click();
  await expect(page).toHaveURL(`/vulnerabilities?status=open&before=${fixedLateFinding.id}&page=2`);

  // Loaded rows stay visible under the warning banner while Retry recovers the failed page.
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(table).toContainText(openPastDueFinding.title);
  expect(pageTwoAttempts).toBe(2);

  failPageTwo = false;
  await retry.click();
  await expect(table).toContainText(pageTwoFinding.title);
  await expect(retry).toHaveCount(0);

  const previousLink = page.getByRole("link", { name: "Previous page" });
  await expect(previousLink).toHaveAttribute("href", "/vulnerabilities?status=open");
  await previousLink.click();
  await expect(page).toHaveURL("/vulnerabilities?status=open");
  await expect(table).toContainText(openPastDueFinding.title);

  // An empty page-2 cursor keeps list chrome, avoids the empty-register state, and returns to page 1.
  const emptyPageTwo = page.waitForResponse((res) =>
    /\/api\/vulnerabilities(?:\?|$)/.test(res.url()) && new URL(res.url()).searchParams.get("before") === "1",
  );
  await page.goto("/vulnerabilities?status=open&before=1&page=2");
  await emptyPageTwo;
  await expect(page.getByRole("status").filter({ hasText: "Loading vulnerabilities" })).toHaveCount(0);
  await expect(page.getByRole("search", { name: "Filter vulnerabilities" })).toBeVisible();
  await expect(page.getByRole("searchbox")).toBeVisible();
  await expect(page.getByRole("button", { name: "Deadline policy", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No vulnerabilities recorded" })).toHaveCount(0);

  const firstPageButton = page.getByRole("button", { name: "Go to the first page", exact: true });
  await expect(firstPageButton).toBeVisible();
  await firstPageButton.click();
  await expect(page).toHaveURL(/\/vulnerabilities\?status=open$/);
  await expect(table).toContainText(openPastDueFinding.title);

  // An unfiltered address with a page cursor shows the sections from their first rows, with no pager.
  await page.goto("/vulnerabilities?before=1&page=2");
  await expect(page.getByRole("table", { name: "Past due" })).toContainText(openPastDueFinding.title);
  await expect(page.getByRole("navigation", { name: "Vulnerability pages" })).toHaveCount(0);

  // A later page out of the member's scope withdraws the register, and no page is read again.
  pageTwoMissing = true;
  reads = [];
  await page.goto("/vulnerabilities?status=open");
  await nextLink.click();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await settleReads(page);
  expect(reads).toEqual([null, fixedLateFinding.id]);
});

test("opens the peek on desktop with Escape close and Open full record href, and opens the record page directly below 640 px", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route(/\/api\/vulnerabilities\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/vulnerabilities\/(\d+)/.exec(route.request().url())?.[1];
    const record = id === fixedLateFinding.id ? fixedLateFinding : openPastDueFinding;
    return route.fulfill({ json: makeDetail(operator, record) });
  });
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        vulnerabilities: [openPastDueFinding, fixedLateFinding],
        nextBefore: null,
        summary: defaultSummary,
      },
    }),
  );

  await page.goto("/vulnerabilities?severity=high");
  const titleLink = page.getByRole("link", { name: openPastDueFinding.title, exact: true });
  await expect(titleLink).toBeVisible();
  // The peek steps through the rows of the open sections: open the folded Fixed one too.
  await page.getByRole("button", { name: "Fixed 1", exact: true }).click();

  await expect(titleLink).toHaveAttribute("href", `/vulnerabilities?severity=high&peek=vulnerability%3A${openPastDueFinding.id}`);
  await titleLink.click();
  await expect(page).toHaveURL(`/vulnerabilities?severity=high&peek=vulnerability%3A${openPastDueFinding.id}`);

  const peek = page.getByRole("dialog", { name: openPastDueFinding.title });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("Priya Shah");
  await expect(peek).toContainText("Payments API");

  const fullRecordLink = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(fullRecordLink).toHaveAttribute(
    "href",
    `/vulnerabilities/${openPastDueFinding.id}?from=%3Fseverity%3Dhigh`,
  );

  // Moving to the next sibling in the peek replaces the URL cleanly.
  await peek.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page).toHaveURL(`/vulnerabilities?severity=high&peek=vulnerability%3A${fixedLateFinding.id}`);
  await expect(page.getByRole("dialog", { name: fixedLateFinding.title })).toBeVisible();

  // Escape closes the peek and keeps the filter intact.
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL("/vulnerabilities?severity=high");
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // Below 640 px, the title links directly to the record page and preserves the filter query.
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(titleLink).toHaveAttribute(
    "href",
    `/vulnerabilities/${openPastDueFinding.id}?from=%3Fseverity%3Dhigh`,
  );
  await titleLink.click();
  await expect(page).toHaveURL(`/vulnerabilities/${openPastDueFinding.id}?from=%3Fseverity%3Dhigh`);
  await expect(page.getByRole("heading", { name: openPastDueFinding.title, level: 1 })).toBeVisible();
});

test("renders the record page with breadcrumbs preserving search, tabs in URL, permanent Late state, and 404 empty state", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route(/\/api\/vulnerabilities\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/vulnerabilities\/(\d+)/.exec(route.request().url())?.[1];
    if (id === fixedLateFinding.id) {
      return route.fulfill({ json: makeDetail(operator, fixedLateFinding) });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, vulnerabilities: [fixedLateFinding], nextBefore: null, summary: defaultSummary },
    }),
  );

  await page.goto(`/vulnerabilities/${fixedLateFinding.id}?from=%3Ftimeliness%3Dlate`);
  await expect(page.getByRole("heading", { name: fixedLateFinding.title, level: 1 })).toBeVisible();
  await expect(page.getByText(/Late · due/).first()).toBeVisible();

  const breadcrumbLink = page.getByRole("navigation", { name: "Vulnerability navigation" })
    .getByRole("link", { name: "Vulnerabilities", exact: true });
  await expect(breadcrumbLink).toHaveAttribute("href", "/vulnerabilities?timeliness=late");

  await page.getByRole("tab", { name: /^Closure/ }).click();
  await expect(page).toHaveURL(`/vulnerabilities/${fixedLateFinding.id}?tab=closure&from=%3Ftimeliness%3Dlate`);
  await expect(page.getByText("PR #884")).toBeVisible();

  await page.getByRole("tab", { name: /History/ }).click();
  await expect(page).toHaveURL(`/vulnerabilities/${fixedLateFinding.id}?tab=history&from=%3Ftimeliness%3Dlate`);
  await expect(page.getByText("Marked fixed", { exact: true })).toBeVisible();

  await breadcrumbLink.click();
  await expect(page).toHaveURL("/vulnerabilities?timeliness=late");

  await page.goto("/vulnerabilities/99999");
  await expect(page.getByRole("heading", { name: "Vulnerability", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Vulnerability not found", level: 2 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to vulnerabilities", exact: true })).toHaveAttribute("href", "/vulnerabilities");
});

test("enforces role boundaries: participant and tester are blocked without API calls; reviewer is read-only", async ({ page }) => {
  let currentAccess: WorkspaceAccess | undefined = participant;
  await mockSession(page, () => currentAccess);
  const reviewerFinding: Vulnerability = { ...openPastDueFinding };
  delete reviewerFinding.ownerActive;
  let apiCalls = 0;
  let policyCalls = 0;
  let reviewerEmpty = false;
  await page.route(/\/api\/vulnerabilities/, (route) => {
    const url = route.request().url();
    if (url.includes("/policy")) {
      policyCalls += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    apiCalls += 1;
    const access = currentAccess ?? reviewer;
    const finding = access.role === "reviewer" ? reviewerFinding : openPastDueFinding;
    if (url.includes(`/${openPastDueFinding.id}`)) {
      return route.fulfill({ json: makeDetail(access, finding) });
    }
    if (reviewerEmpty) {
      return route.fulfill({
        json: {
          access,
          vulnerabilities: [],
          nextBefore: null,
          summary: emptySummary,
        },
      });
    }
    return route.fulfill({
      json: {
        access,
        vulnerabilities: [finding],
        nextBefore: null,
        summary: { ...defaultSummary, total: 1, open: 1, inProgress: 0, fixedLate: 0 },
      },
    });
  });

  // Participant and tester cannot access either the register or a direct record URL.
  for (const roleAccess of [participant, tester]) {
    currentAccess = roleAccess;
    for (const path of ["/vulnerabilities", `/vulnerabilities/${openPastDueFinding.id}`]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    }
  }
  expect(apiCalls).toBe(0);

  // Reviewer sees selected findings read-only with no mutation actions and omitted ownerActive decoded cleanly.
  currentAccess = reviewer;
  await page.goto("/vulnerabilities");
  await expect(page.getByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeVisible();
  const reviewerPastDue = page.getByRole("table", { name: "Past due" });
  await expect(reviewerPastDue).toContainText(openPastDueFinding.title);
  await expect(reviewerPastDue).toContainText("Priya Shah");
  await expect(reviewerPastDue).not.toContainText("No longer an operator");
  await expect(page.getByRole("button", { name: "Add vulnerability" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import CSV" })).toHaveCount(0);

  await page.goto(`/vulnerabilities/${openPastDueFinding.id}`);
  await expect(page.getByRole("heading", { name: openPastDueFinding.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Mark fixed" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit details" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Share with audit engagement" })).toHaveCount(0);

  // Empty register for a reviewer hides filters, the count, Deadline policy, and header overflow without fetching policy.
  reviewerEmpty = true;
  const reviewerEmptyResponse = page.waitForResponse((res) =>
    /\/api\/vulnerabilities(?:\?|$)/.test(res.url()) && res.request().method() === "GET",
  );
  await page.goto("/vulnerabilities");
  await reviewerEmptyResponse;
  await expect(page.getByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "Loading vulnerabilities" })).toHaveCount(0);
  await expect(page.getByRole("search", { name: "Filter vulnerabilities" })).toHaveCount(0);
  await expect(page.getByRole("main").getByRole("heading", { level: 2 })).toBeVisible();
  await expect(page.getByRole("searchbox")).toHaveCount(0);
  await expect(page.getByRole("combobox")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^(Found date|Filters)/ })).toHaveCount(0);
  await expect(page.getByRole("link", { name: /^Open:/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Deadline policy" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More vulnerability register actions" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add vulnerability" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import CSV" })).toHaveCount(0);
  expect(policyCalls).toBe(0);
});

test("returns to sign-in when the session expires during a vulnerability register query", async ({ page }) => {
  let access: WorkspaceAccess | undefined = operator;
  await mockSession(page, () => access);
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    if (new URL(route.request().url()).searchParams.has("before")) {
      access = undefined;
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        vulnerabilities: [openPastDueFinding],
        nextBefore: openPastDueFinding.id,
        summary: defaultSummary,
      },
    });
  });

  await page.goto("/vulnerabilities?status=open");
  await expect(page.getByRole("table", { name: "Vulnerabilities" })).toContainText(openPastDueFinding.title);

  await page.getByRole("link", { name: "Next page" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view vulnerabilities", exact: true })).toBeVisible();
  await expect(page.getByText(openPastDueFinding.title)).toHaveCount(0);
});

test("pages vulnerability history via Astryx Pagination and keeps loaded entries on Retry", async ({ page }) => {
  await mockSession(page, () => operator);
  let failHistoryPage = true;
  const requestedCursors: Array<string | null> = [];

  await page.route(/\/api\/vulnerabilities\/101(?:\?|$)/, (route) =>
    route.fulfill({
      json: makeDetail(operator, openPastDueFinding, {
        history: [
          {
            id: "3",
            kind: "updated",
            summary: "Assigned remediation owner.",
            actorMemberId: priya.id,
            actor: priya,
            recordedAt: "2026-11-05T10:00:00Z",
          },
          {
            id: "2",
            kind: "reviewer_selected",
            summary: "Shared with SOC 2 Type II 2026.",
            actorMemberId: priya.id,
            actor: priya,
            recordedAt: "2026-11-03T10:00:00Z",
          },
        ],
        historyNextBefore: "2",
      }),
    }),
  );

  await page.route(/\/api\/vulnerabilities\/101\/history(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    requestedCursors.push(before);
    if (failHistoryPage) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        history: [
          {
            id: "1",
            kind: "created",
            summary: "Initial scanner import recorded.",
            actorMemberId: priya.id,
            actor: priya,
            recordedAt: "2026-11-01T09:00:00Z",
          },
        ],
        nextBefore: null,
      },
    });
  });

  await page.goto(`/vulnerabilities/${openPastDueFinding.id}?tab=history`);
  await expect(page.getByRole("tab", { name: /^History/ })).toContainText("2+");

  const historyList = page.getByRole("list", { name: "Vulnerability history" });
  await expect(historyList).toContainText("Assigned remediation owner.");
  await expect(historyList).toContainText("Shared with SOC 2 Type II 2026.");

  const historyPagination = page.getByRole("navigation", { name: "Vulnerability history pages" });
  const nextPage = historyPagination.getByRole("button", { name: "Next page" });
  await expect(nextPage).toBeEnabled();
  await nextPage.click();

  // Shared QueryClient retries a transient 503 once before surfacing Retry while preserving loaded entries.
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(historyList).toContainText("Assigned remediation owner.");
  expect(requestedCursors).toEqual(["2", "2"]);

  failHistoryPage = false;
  await retry.click();
  await expect(historyList).toContainText("Initial scanner import recorded.");
  await expect(retry).toHaveCount(0);
  await expect(nextPage).toBeDisabled();

  // Previous page returns to page 1 entries without re-fetching.
  const prevPage = historyPagination.getByRole("button", { name: "Previous page" });
  await expect(prevPage).toBeEnabled();
  await prevPage.click();
  await expect(historyList).toContainText("Assigned remediation owner.");
  expect(requestedCursors).toEqual(["2", "2", "2"]);
});

test("withdraws vulnerability history immediately on 401, 403, or scope mismatch and shows missing state on 404", async ({ page }) => {
  let currentAccess: WorkspaceAccess | undefined = reviewer;
  await mockSession(page, () => currentAccess);

  const reviewerFinding: Vulnerability = { ...openPastDueFinding };
  delete reviewerFinding.ownerActive;

  let historyMode: "404" | "ok" | "scope_mismatch" | "403" | "401" = "404";
  let historyCalls = 0;

  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        vulnerabilities: [reviewerFinding],
        nextBefore: null,
        summary: { ...defaultSummary, total: 1, open: 1, inProgress: 0, fixedLate: 0 },
      },
    }),
  );

  await page.route(/\/api\/vulnerabilities\/101(?:\?|$)/, (route) =>
    route.fulfill({
      json: makeDetail(reviewer, reviewerFinding, {
        history: [
          {
            id: "3",
            kind: "updated",
            summary: "Assigned remediation owner.",
            actorMemberId: priya.id,
            actor: priya,
            recordedAt: "2026-11-05T10:00:00Z",
          },
          {
            id: "2",
            kind: "reviewer_selected",
            summary: "Shared with SOC 2 Type II 2026.",
            actorMemberId: priya.id,
            actor: priya,
            recordedAt: "2026-11-03T10:00:00Z",
          },
        ],
        historyNextBefore: "2",
      }),
    }),
  );

  await page.route(/\/api\/vulnerabilities\/101\/history(?:\?|$)/, (route) => {
    historyCalls += 1;
    if (historyMode === "404") {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if (historyMode === "ok") {
      return route.fulfill({
        json: {
          access: reviewer,
          history: [
            {
              id: "1",
              kind: "created",
              summary: "Initial scanner import recorded.",
              actorMemberId: priya.id,
              actor: priya,
              recordedAt: "2026-11-01T09:00:00Z",
            },
          ],
          nextBefore: null,
        },
      });
    }
    if (historyMode === "scope_mismatch") {
      return route.fulfill({
        json: {
          access: { ...reviewer, workspaceId: "other-workspace" },
          history: [],
          nextBefore: null,
        },
      });
    }
    if (historyMode === "403") {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    currentAccess = undefined;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });

  // 1. A 404 on history (e.g. finding unselected mid-read) replaces the page with the record's not-found state, not Retry.
  await page.goto(`/vulnerabilities/${openPastDueFinding.id}?tab=history`);
  await expect(page.getByText("Assigned remediation owner.")).toBeVisible();
  await page.getByRole("navigation", { name: "Vulnerability history pages" })
    .getByRole("button", { name: "Next page" })
    .click();
  await expect(page.getByRole("heading", { name: "Vulnerability", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Vulnerability not found", level: 2 })).toBeVisible();
  await expect(page.getByText("Assigned remediation owner.")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  expect(historyCalls).toBe(1);

  // Returning through SPA navigation after the finding is shared again clears the stale 404 from QueryClient cache.
  historyMode = "ok";
  await page.getByRole("link", { name: "Back to vulnerabilities", exact: true }).click();
  await page.getByRole("link", { name: reviewerFinding.title, exact: true }).click();
  await page.getByRole("dialog", { name: reviewerFinding.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await page.getByRole("tab", { name: /^History/ }).click();
  await page.getByRole("navigation", { name: "Vulnerability history pages" })
    .getByRole("button", { name: "Next page" })
    .click();
  await expect(page.getByText("Initial scanner import recorded.")).toBeVisible();
  expect(historyCalls).toBe(2);

  // 2. A scope mismatch clears loaded history entries immediately and shows the unavailable state without Retry.
  historyMode = "scope_mismatch";
  await page.goto(`/vulnerabilities/${openPastDueFinding.id}?tab=history`);
  await expect(page.getByText("Assigned remediation owner.")).toBeVisible();
  await page.getByRole("navigation", { name: "Vulnerability history pages" })
    .getByRole("button", { name: "Next page" })
    .click();
  await expect(page.getByRole("heading", { name: "View unavailable", level: 2 })).toBeVisible();
  await expect(page.getByText("Assigned remediation owner.")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  expect(historyCalls).toBe(3);

  // 3. A 403 withdraws loaded history entries at once and transitions through the shared refusal boundary.
  historyMode = "403";
  await page.goto(`/vulnerabilities/${openPastDueFinding.id}?tab=history`);
  await expect(page.getByText("Assigned remediation owner.")).toBeVisible();
  await page.getByRole("navigation", { name: "Vulnerability history pages" })
    .getByRole("button", { name: "Next page" })
    .click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByText("Assigned remediation owner.")).toHaveCount(0);
  expect(historyCalls).toBe(4);

  // 4. A 401 withdraws loaded history entries at once and returns to sign-in.
  historyMode = "401";
  await page.goto(`/vulnerabilities/${openPastDueFinding.id}?tab=history`);
  await expect(page.getByText("Assigned remediation owner.")).toBeVisible();
  await page.getByRole("navigation", { name: "Vulnerability history pages" })
    .getByRole("button", { name: "Next page" })
    .click();
  await expect(page.getByRole("heading", { name: "Sign in to view vulnerabilities", exact: true })).toBeVisible();
  await expect(page.getByText("Assigned remediation owner.")).toHaveCount(0);
  expect(historyCalls).toBe(5);
});

test("orders vulnerabilities on the server from the sort menu, keeps the order in the address, and pages a sorted list by page number", async ({ page }) => {
  await mockSession(page, () => operator);
  const queries: URLSearchParams[] = [];
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    queries.push(params);
    if (params.get("sort") === "due_asc") {
      const secondPage = params.get("page") === "2";
      return route.fulfill({
        json: {
          access: operator,
          vulnerabilities: secondPage ? [fixedLateFinding] : [openPastDueFinding],
          nextBefore: null,
          hasMore: !secondPage,
          summary: defaultSummary,
        },
      });
    }
    return route.fulfill({
      json: { access: operator, vulnerabilities: [fixedLateFinding], nextBefore: null, hasMore: false, summary: defaultSummary },
    });
  });

  await page.goto("/vulnerabilities?status=fixed");
  const table = page.getByRole("table", { name: "Vulnerabilities" });
  await expect(table).toContainText(fixedLateFinding.title);
  // One list with no order in its address reads newest first, and the menu says so.
  await expect(page.getByRole("button", { name: "Sort: Newest first", exact: true })).toBeVisible();

  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Due first", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?status=fixed&sort=due_asc$/);
  await expect(table).toContainText(openPastDueFinding.title);
  expect(queries.at(-1)?.get("sort")).toBe("due_asc");
  expect(queries.at(-1)?.get("status")).toBe("fixed");

  const next = page.getByRole("navigation", { name: "Vulnerability pages" }).getByRole("link", { name: /next/i });
  await expect(next).toHaveAttribute("href", "/vulnerabilities?status=fixed&sort=due_asc&page=2");
  await next.click();
  await expect(table).toContainText(fixedLateFinding.title);
  expect(queries.at(-1)?.get("page")).toBe("2");
  expect(queries.at(-1)?.get("before")).toBeNull();

  // Clearing filters keeps the order, and every section reads its first page in it.
  queries.length = 0;
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?sort=due_asc$/);
  await expect(page.getByRole("table", { name: "Past due" })).toContainText(openPastDueFinding.title);
  expect(queries.map((query) => [query.get("status") ?? query.get("timeliness"), query.get("sort"), query.get("page")]).sort())
    .toEqual([
      ["accepted", "due_asc", null],
      ["due_soon", "due_asc", null],
      ["false_positive", "due_asc", null],
      ["fixed", "due_asc", null],
      ["open_past_due", "due_asc", null],
      ["within_deadline", "due_asc", null],
    ]);

  // Newest first, chosen over the sections, is an order of its own and every section reads in it.
  queries.length = 0;
  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Newest first", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?sort=newest$/);
  await expect(page.getByRole("button", { name: "Sort: Newest first", exact: true })).toBeVisible();
  await expect.poll(() => queries.length).toBe(6);
  expect(queries.map((query) => [query.get("status") ?? query.get("timeliness"), query.get("sort"), query.get("page")]).sort())
    .toEqual([
      ["accepted", "newest", null],
      ["due_soon", "newest", null],
      ["false_positive", "newest", null],
      ["fixed", "newest", null],
      ["open_past_due", "newest", null],
      ["within_deadline", "newest", null],
    ]);

  // The register's own order, most urgent first, leaves the address without an order; the sections that need action
  // then read their most urgent rows from the server, and the closed ones their newest.
  queries.length = 0;
  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Most urgent", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities$/);
  await expect(page.getByRole("button", { name: "Sort: Most urgent", exact: true })).toBeVisible();
  await expect.poll(() => queries.length).toBe(6);
  expect(queries.map((query) => [query.get("status") ?? query.get("timeliness"), query.get("sort"), query.get("page")]).sort())
    .toEqual([
      ["accepted", null, null],
      ["due_soon", "urgency", null],
      ["false_positive", null, null],
      ["fixed", null, null],
      ["open_past_due", "urgency", null],
      ["within_deadline", "urgency", null],
    ]);
});

test("the open past due link keeps the chosen order in its address, so opening it in a new tab stays in that order", async ({ page }) => {
  await mockSession(page, () => operator);
  const queries: URLSearchParams[] = [];
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    queries.push(params);
    return route.fulfill({
      json: {
        access: operator,
        vulnerabilities: params.get("timeliness") === "open_past_due" ? [openPastDueFinding] : [openPastDueFinding, fixedLateFinding],
        nextBefore: null,
        hasMore: false,
        summary: defaultSummary,
      },
    });
  });

  await page.goto("/vulnerabilities?sort=due_asc");
  const link = page.getByRole("link", { name: "1 open past due", exact: true });
  await expect(link).toBeVisible();
  const href = new URL((await link.getAttribute("href")) ?? "", "http://localhost");
  expect(href.pathname).toBe("/vulnerabilities");
  expect(href.searchParams.get("sort")).toBe("due_asc");
  expect(href.searchParams.get("timeliness")).toBe("open_past_due");
  expect(href.searchParams.has("page")).toBe(false);

  await link.click();
  await expect(page).toHaveURL((url) => url.searchParams.get("sort") === "due_asc"
    && url.searchParams.get("timeliness") === "open_past_due");
  expect(queries.at(-1)?.get("sort")).toBe("due_asc");
  expect(queries.at(-1)?.get("timeliness")).toBe("open_past_due");
});

const pastDueCritical = makeVulnerability({
  id: "120",
  title: "Remote code execution in the image resizer",
  severity: "critical",
  dueDate: "2026-12-05",
});
const dueSoonCritical = makeVulnerability({
  id: "121",
  title: "Unauthenticated admin endpoint on the reporting service",
  severity: "critical",
  dueDate: "2026-12-20",
  timeliness: "due_soon",
});
// An acceptance that expired returns the vulnerability to open: the register reads it as open, within its deadline.
const expiredAcceptance = makeVulnerability({
  id: "122",
  title: "Outdated jQuery on the marketing site",
  dueDate: "2027-01-10",
  timeliness: "within_deadline",
  acceptanceExpired: true,
});
const acceptedFinding = makeVulnerability({
  id: "123",
  title: "Self-signed certificate on the lab printer",
  severity: "low",
  status: "accepted",
  timeliness: "accepted",
});
const falsePositiveFinding = makeVulnerability({
  id: "124",
  title: "Scanner flagged a test key in the fixtures",
  severity: "medium",
  status: "false_positive",
  timeliness: "false_positive",
});
const sectionedItems = [
  openPastDueFinding,
  pastDueCritical,
  dueSoonCritical,
  expiredAcceptance,
  pageTwoFinding,
  fixedLateFinding,
  acceptedFinding,
  falsePositiveFinding,
];
const sectionedSummary: VulnerabilitySummary = {
  total: 8,
  open: 4,
  inProgress: 1,
  openPastDue: 2,
  fixedOnTime: 0,
  fixedLate: 1,
  accepted: 1,
  falsePositive: 1,
};

/** Answers each read with the vulnerabilities its status and timeliness filters name, as the server does. */
async function routeRegister(page: Page, items: readonly Vulnerability[], summary: VulnerabilitySummary) {
  await page.route(/\/api\/vulnerabilities\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/vulnerabilities\/(\d+)/.exec(route.request().url())?.[1];
    const record = items.find((item) => item.id === id);
    return record ? route.fulfill({ json: makeDetail(operator, record) }) : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const status = params.get("status");
    const timeliness = params.get("timeliness");
    const listed = items.filter((item) => (!status || item.status === status) && (!timeliness || item.timeliness === timeliness));
    return route.fulfill({ json: { access: operator, vulnerabilities: listed, nextBefore: null, hasMore: false, summary } });
  });
}

const sectionTriggers = (page: Page) =>
  page.getByRole("main").getByRole("button", { name: /^(Past due|Open|Fixed|Accepted|False positive) \d+$/ });

test("lists past due, then open vulnerabilities, most severe first, folds the closed ones, and counts each section by the rows it lists", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  await routeRegister(page, sectionedItems, sectionedSummary);

  await page.goto("/vulnerabilities");
  await expect(sectionTriggers(page)).toHaveText([/^Past due\s*2$/, /^Open\s*3$/, /^Fixed\s*1$/, /^Accepted\s*1$/, /^False positive\s*1$/]);
  for (const [name, expanded] of [["Past due 2", "true"], ["Open 3", "true"], ["Fixed 1", "false"], ["Accepted 1", "false"], ["False positive 1", "false"]]) {
    await expect(page.getByRole("button", { name: name!, exact: true })).toHaveAttribute("aria-expanded", expanded!);
  }

  // Inside the sections that need action: the most severe first, then the nearest deadline. The vulnerability whose
  // acceptance expired is open again, so it is listed and counted under Open, not Accepted.
  await expect(page.getByRole("table", { name: "Past due" }).getByRole("link")).toHaveText([pastDueCritical.title, openPastDueFinding.title]);
  await expect(page.getByRole("table", { name: "Open" }).getByRole("link")).toHaveText([
    dueSoonCritical.title,
    expiredAcceptance.title,
    pageTwoFinding.title,
  ]);
  await expect(page.getByRole("table", { name: "Accepted" })).toHaveCount(0);

  // A folded section opens on its trigger and lists its rows, each with its status.
  await page.getByRole("button", { name: "Accepted 1", exact: true }).click();
  const accepted = page.getByRole("table", { name: "Accepted" });
  await expect(accepted.getByRole("link")).toHaveText([acceptedFinding.title]);
  await expect(accepted.getByRole("row", { name: new RegExp(acceptedFinding.title) })).toContainText("Accepted");

  // A status or timeliness filter lists one plain list instead.
  const statusCombo = await revealFilterCombobox(page, "Status");
  await statusCombo.click();
  await page.getByRole("option", { name: "Open", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?status=open$/);
  await expect(page.getByRole("table", { name: "Vulnerabilities" })).toContainText(expiredAcceptance.title);
  await expect(sectionTriggers(page)).toHaveCount(0);
});

test("a section cut short at its first page counts all its rows and links to the filter that lists them", async ({ page }) => {
  await mockSession(page, () => operator);
  const pastDue = Array.from({ length: 30 }, (_, index) => makeVulnerability({
    id: String(500 - index),
    title: `Past due finding ${index + 1}`,
    severity: index < 5 ? "critical" : "high",
    dueDate: `2026-11-${String(index % 28 + 1).padStart(2, "0")}`,
  }));
  const withinDeadline = Array.from({ length: 30 }, (_, index) => makeVulnerability({
    id: String(400 - index),
    title: `Open finding ${index + 1}`,
    dueDate: "2027-02-01",
    timeliness: "within_deadline",
  }));
  const summary: VulnerabilitySummary = { ...emptySummary, total: 87, open: 87, openPastDue: 45 };
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const timeliness = params.get("timeliness");
    const listed = timeliness === "open_past_due" ? pastDue
      : timeliness === "within_deadline" ? withinDeadline
        : timeliness === "due_soon" ? [dueSoonCritical]
          : [];
    return route.fulfill({
      json: {
        access: operator,
        vulnerabilities: listed,
        nextBefore: listed.length === 30 ? listed.at(-1)!.id : null,
        hasMore: listed.length === 30,
        summary,
      },
    });
  });

  await page.goto("/vulnerabilities");
  await expect(sectionTriggers(page)).toHaveText([/^Past due\s*45$/, /^Open\s*42$/]);
  await expect(page.getByRole("table", { name: "Past due" }).getByRole("link")).toHaveCount(30);
  await expect(page.getByRole("table", { name: "Open" }).getByRole("link")).toHaveCount(31);

  // Open is due soon and within deadline together: the part cut short names itself, and each link names its section,
  // so a list of links tells them apart. The list it opens keeps the order the section had.
  const openRest = page.getByRole("link", { name: "Show all 41 within deadline in Open", exact: true });
  await expect(openRest).toHaveAttribute("href", "/vulnerabilities?timeliness=within_deadline&sort=urgency");

  const pastDueRest = page.getByRole("link", { name: "Show all 45 in Past due", exact: true });
  await expect(pastDueRest).toHaveAttribute("href", "/vulnerabilities?timeliness=open_past_due&sort=urgency");
  await pastDueRest.click();
  await expect(page).toHaveURL(/\/vulnerabilities\?timeliness=open_past_due&sort=urgency$/);
  const listed = page.getByRole("table", { name: "Vulnerabilities" });
  await expect(listed.getByRole("link")).toHaveCount(30);
  await expect(page.getByRole("navigation", { name: "Vulnerability pages" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sort: Most urgent", exact: true })).toBeVisible();
  // The link went away with the click: the first row of the list it opened takes focus.
  await expect(listed.getByRole("link").first()).toBeFocused();
});

test("the sections read their most urgent rows from the server and the sort menu names that order", async ({ page }) => {
  await mockSession(page, () => operator);
  const queries: URLSearchParams[] = [];
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    queries.push(params);
    const timeliness = params.get("timeliness");
    const status = params.get("status");
    const listed = sectionedItems.filter((item) => (!status || item.status === status) && (!timeliness || item.timeliness === timeliness));
    return route.fulfill({ json: { access: operator, vulnerabilities: listed, nextBefore: null, hasMore: false, summary: sectionedSummary } });
  });

  await page.goto("/vulnerabilities");
  await expect(page.getByRole("table", { name: "Past due" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sort: Most urgent", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Sort: Newest first/ })).toHaveCount(0);
  // The groups that need action ask for the urgency order, so a tier of more rows than a page keeps its earliest
  // deadlines on the first one; the closed groups read in the register's own newest order.
  expect(queries.map((query) => [query.get("status") ?? query.get("timeliness"), query.get("sort")]).sort())
    .toEqual([
      ["accepted", null],
      ["due_soon", "urgency"],
      ["false_positive", null],
      ["fixed", null],
      ["open_past_due", "urgency"],
      ["within_deadline", "urgency"],
    ]);
});

test("under a filter the counts do not follow, a section cut short shows no count", async ({ page }) => {
  await mockSession(page, () => operator);
  const pastDue = Array.from({ length: 30 }, (_, index) => makeVulnerability({
    id: String(500 - index),
    title: `Past due finding ${index + 1}`,
    severity: "critical",
    dueDate: "2026-11-01",
  }));
  const summary: VulnerabilitySummary = { ...emptySummary, total: 87, open: 87, openPastDue: 45 };
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const cut = params.get("timeliness") === "open_past_due";
    return route.fulfill({
      json: {
        access: operator,
        vulnerabilities: cut ? pastDue : [dueSoonCritical],
        nextBefore: cut ? pastDue.at(-1)!.id : null,
        hasMore: cut,
        summary,
      },
    });
  });

  // A severity filter is one the summary does not count, so the 45 past due rows say nothing about how many are critical.
  await page.goto("/vulnerabilities?severity=critical");
  await expect(page.getByRole("table", { name: "Past due" }).getByRole("link")).toHaveCount(30);
  await expect(page.getByRole("button", { name: "Past due", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Past due 30", exact: true })).toHaveCount(0);
  // The section that is whole still counts its rows, and the link to the rest has no number either.
  await expect(page.getByRole("button", { name: "Open 1", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Show all in Past due", exact: true })).toHaveAttribute(
    "href",
    "/vulnerabilities?severity=critical&timeliness=open_past_due&sort=urgency",
  );
});

test("the list has one select-all, which selects the rows of the open sections and none of a folded one", async ({ page }) => {
  await mockSession(page, () => operator);
  await routeRegister(page, sectionedItems, sectionedSummary);

  await page.goto("/vulnerabilities");
  await expect(page.getByRole("table", { name: "Open" })).toContainText(pageTwoFinding.title);
  // One select-all above the sections; no section's table has one of its own.
  const selectAll = page.getByRole("checkbox", { name: "Select all rows" });
  await expect(selectAll).toHaveCount(1);
  await expect(page.getByRole("table").getByRole("checkbox", { name: "Select all rows" })).toHaveCount(0);
  await selectAll.check();
  const toolbar = page.getByRole("toolbar", { name: "Selected vulnerabilities" });
  await expect(toolbar.getByText("5 selected")).toBeVisible();

  // The folded Fixed section's row was not selected.
  await page.getByRole("button", { name: "Fixed 1", exact: true }).click();
  await expect(page.getByRole("checkbox", { name: fixedLateFinding.title })).not.toBeChecked();
  await expect(selectAll).not.toBeChecked();
  await page.getByRole("button", { name: "Unselect all", exact: true }).click();

  // With the first section folded, the select-all selects only what is open.
  await page.getByRole("button", { name: "Past due 2", exact: true }).click();
  await expect(page.getByRole("table", { name: "Past due" })).toHaveCount(0);
  await expect(selectAll).toHaveCount(1);
  await selectAll.check();
  await expect(toolbar.getByText("4 selected")).toBeVisible();
  await expect(page.getByRole("checkbox", { name: fixedLateFinding.title })).toBeChecked();
});

test("the peek steps through the rows of the open sections, and a peek on a folded row opens its section", async ({ page }) => {
  await mockSession(page, () => operator);
  await routeRegister(page, sectionedItems, sectionedSummary);

  await page.goto("/vulnerabilities");
  await page.getByRole("link", { name: openPastDueFinding.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: openPastDueFinding.title });
  await expect(peek).toBeVisible();
  // From the last past-due row, Next goes on to the first open row.
  await peek.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page.getByRole("dialog", { name: dueSoonCritical.title })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.goto(`/vulnerabilities?peek=vulnerability%3A${acceptedFinding.id}`);
  await expect(page.getByRole("dialog", { name: acceptedFinding.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Accepted 1", exact: true })).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByRole("table", { name: "Accepted" })).toContainText(acceptedFinding.title);
});
