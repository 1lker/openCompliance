import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Vulnerability, VulnerabilityDetail, VulnerabilitySummary } from "../src/vulnerabilities/types";
import { person } from "./support/people";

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
      : params.get("severity") === "high"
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

  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities$/);
  await expect(table).toContainText(fixedLateFinding.title);

  // Clicking a summary strip link filters the register via the URL.
  await page.getByRole("link", { name: /^Fixed late:/ }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?timeliness=late$/);
  await expect(table).toContainText(fixedLateFinding.title);
  await expect(table).not.toContainText(openPastDueFinding.title);

  // Interactive filter controls narrow the populated register.
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities$/);
  await expect(table).toContainText(openPastDueFinding.title);
  await expect(table).toContainText(fixedLateFinding.title);

  await page.getByRole("combobox", { name: "Severity", exact: true }).click();
  await page.getByRole("option", { name: "High", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?severity=high$/);
  await expect(table).toContainText(openPastDueFinding.title);
  await expect(table).not.toContainText(fixedLateFinding.title);
});

test(
  "hides filters and zero counts on an empty register, keeps the empty state in view at 360 px, and opens Deadline policy directly",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockSession(page, () => operator);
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
    let populated = false;

    await page.route(/\/api\/vulnerabilities\/policy(?:\?|$)/, (route) =>
      route.fulfill({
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
      }),
    );

    await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
      const params = new URL(route.request().url()).searchParams;
      const items = populated && params.get("severity") !== "critical" ? [openPastDueFinding] : [];
      return route.fulfill({
        json: {
          access: operator,
          vulnerabilities: items,
          nextBefore: null,
          summary: populated ? defaultSummary : emptySummary,
        },
      });
    });

    await page.goto("/vulnerabilities");
    await expect(page.getByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeVisible();

    // Empty register hides search, facet selectors, date filter, and zero-count summary strip.
    await expect(page.getByRole("searchbox")).toHaveCount(0);
    await expect(page.getByRole("combobox")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Filter by found date|More filters/ })).toHaveCount(0);
    await expect(page.getByLabel("Vulnerability summary")).toHaveCount(0);
    await expect(page.getByRole("link", { name: /^Open:/ })).toHaveCount(0);

    // Empty state and its Deadline policy trigger stay in view without scrolling at 1440 px and 360 px.
    const emptyHeading = page.getByRole("main").getByRole("heading", { level: 2 });
    const policyButton = page.getByRole("button", { name: "Deadline policy", exact: true });
    await expect(emptyHeading).toBeInViewport({ ratio: 1 });
    await expect(policyButton).toBeInViewport({ ratio: 1 });

    // Deadline policy opens directly without opening the overflow menu.
    await policyButton.click();
    const policyDrawer = page.getByRole("dialog", { name: "Deadline policy" });
    await expect(policyDrawer).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(policyDrawer).toHaveCount(0);

    // Filtered-to-zero on a populated register keeps filters and Clear filters visible.
    populated = true;
    await page.goto("/vulnerabilities?severity=critical");
    await expect(page.getByRole("searchbox")).toBeVisible();
    await expect(page.getByLabel("Vulnerability summary")).toBeVisible();
    await expect(page.getByRole("button", { name: "Clear filters", exact: true }).first()).toBeVisible();
  },
);

test("pages forward and backward with URL cursors and keeps loaded rows visible on Retry failure", async ({ page }) => {
  await mockSession(page, () => operator);
  let failPageTwo = true;
  let pageTwoAttempts = 0;

  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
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
    pageTwoAttempts += 1;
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

  await page.goto("/vulnerabilities");
  const table = page.getByRole("table", { name: "Vulnerabilities" });
  await expect(table).toContainText(openPastDueFinding.title);
  await expect(table).toContainText(fixedLateFinding.title);

  const nextLink = page.getByRole("link", { name: "Go to next page" });
  await expect(nextLink).toHaveAttribute("href", `/vulnerabilities?before=${fixedLateFinding.id}&page=2`);
  await nextLink.click();
  await expect(page).toHaveURL(`/vulnerabilities?before=${fixedLateFinding.id}&page=2`);

  // Loaded rows stay visible under the warning banner while Retry recovers the failed page.
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(table).toContainText(openPastDueFinding.title);
  expect(pageTwoAttempts).toBe(2);

  failPageTwo = false;
  await retry.click();
  await expect(table).toContainText(pageTwoFinding.title);
  await expect(retry).toHaveCount(0);

  const previousLink = page.getByRole("link", { name: "Go to previous page" });
  await expect(previousLink).toHaveAttribute("href", "/vulnerabilities");
  await previousLink.click();
  await expect(page).toHaveURL("/vulnerabilities");
  await expect(table).toContainText(openPastDueFinding.title);
});

test("opens the peek on desktop with Escape close and Open full record href, and opens the record page directly below 640 px", { tag: "@narrow" }, async ({ page }) => {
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

  const narrow = (page.viewportSize()?.width ?? 1440) < 640;
  if (narrow) {
    await expect(titleLink).toHaveAttribute(
      "href",
      `/vulnerabilities/${openPastDueFinding.id}?from=%3Fseverity%3Dhigh`,
    );
    await titleLink.click();
    await expect(page).toHaveURL(`/vulnerabilities/${openPastDueFinding.id}?from=%3Fseverity%3Dhigh`);
    await expect(page.getByRole("heading", { name: openPastDueFinding.title, level: 1 })).toBeVisible();
    return;
  }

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
  await expect(page.getByRole("heading", { name: "Vulnerability not found", level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to vulnerabilities", exact: true })).toHaveAttribute("href", "/vulnerabilities");
});

test("enforces role boundaries: participant and tester are blocked without API calls; reviewer is read-only", async ({ page }) => {
  let currentAccess: WorkspaceAccess | undefined = participant;
  await mockSession(page, () => currentAccess);
  const reviewerFinding: Vulnerability = { ...openPastDueFinding };
  delete reviewerFinding.ownerActive;
  let apiCalls = 0;
  await page.route(/\/api\/vulnerabilities/, (route) => {
    apiCalls += 1;
    const access = currentAccess ?? reviewer;
    const finding = access.role === "reviewer" ? reviewerFinding : openPastDueFinding;
    if (route.request().url().includes(`/${openPastDueFinding.id}`)) {
      return route.fulfill({ json: makeDetail(access, finding) });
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
  await expect(page.getByRole("table", { name: "Vulnerabilities" })).toContainText(openPastDueFinding.title);
  await expect(page.getByRole("table", { name: "Vulnerabilities" })).toContainText("Priya Shah");
  await expect(page.getByRole("table", { name: "Vulnerabilities" })).not.toContainText("No longer an operator");
  await expect(page.getByRole("button", { name: "Add vulnerability" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import CSV" })).toHaveCount(0);

  await page.goto(`/vulnerabilities/${openPastDueFinding.id}`);
  await expect(page.getByRole("heading", { name: openPastDueFinding.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Mark fixed" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit details" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Manage engagements" })).toHaveCount(0);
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

  await page.goto("/vulnerabilities");
  await expect(page.getByRole("table", { name: "Vulnerabilities" })).toContainText(openPastDueFinding.title);

  await page.getByRole("link", { name: "Go to next page" }).click();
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
  const nextPage = historyPagination.getByRole("button", { name: "Go to next page" });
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
  const prevPage = historyPagination.getByRole("button", { name: "Go to previous page" });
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
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(page.getByRole("heading", { name: "Vulnerability not found", level: 1 })).toBeVisible();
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
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(page.getByText("Initial scanner import recorded.")).toBeVisible();
  expect(historyCalls).toBe(2);

  // 2. A scope mismatch clears loaded history entries immediately and shows the unavailable state without Retry.
  historyMode = "scope_mismatch";
  await page.goto(`/vulnerabilities/${openPastDueFinding.id}?tab=history`);
  await expect(page.getByText("Assigned remediation owner.")).toBeVisible();
  await page.getByRole("navigation", { name: "Vulnerability history pages" })
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(page.getByRole("heading", { name: "Vulnerability unavailable", level: 2 })).toBeVisible();
  await expect(page.getByText("Assigned remediation owner.")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  expect(historyCalls).toBe(3);

  // 3. A 403 withdraws loaded history entries at once and transitions through the shared refusal boundary.
  historyMode = "403";
  await page.goto(`/vulnerabilities/${openPastDueFinding.id}?tab=history`);
  await expect(page.getByText("Assigned remediation owner.")).toBeVisible();
  await page.getByRole("navigation", { name: "Vulnerability history pages" })
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByText("Assigned remediation owner.")).toHaveCount(0);
  expect(historyCalls).toBe(4);

  // 4. A 401 withdraws loaded history entries at once and returns to sign-in.
  historyMode = "401";
  await page.goto(`/vulnerabilities/${openPastDueFinding.id}?tab=history`);
  await expect(page.getByText("Assigned remediation owner.")).toBeVisible();
  await page.getByRole("navigation", { name: "Vulnerability history pages" })
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(page.getByRole("heading", { name: "Sign in to view vulnerabilities", exact: true })).toBeVisible();
  await expect(page.getByText("Assigned remediation owner.")).toHaveCount(0);
  expect(historyCalls).toBe(5);
});
