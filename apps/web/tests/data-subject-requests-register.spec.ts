import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
  DsrPeriodExport,
} from "../src/data-subject-requests/types";
import { revealFilterCombobox } from "./support/filterBar";
import { person } from "./support/people";

const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

const privacyOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "privacy", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const nonPrivacyAdmin: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "ada-lin",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const participant: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marco-alvarez",
  role: "participant",
};

const defaultSettings = {
  dueSoonDays: 7,
  retentionDays: 365,
  updatedAt: null,
};

const unsetSettings = {
  dueSoonDays: null,
  retentionDays: null,
  updatedAt: null,
};

function makeSummary(overrides: Partial<DataSubjectRequestSummary> = {}): DataSubjectRequestSummary {
  return {
    id: "101",
    requesterRef: "DSR-2026-001",
    receivedOn: "2026-11-01",
    intakeChannel: "email",
    processingRole: "controller",
    requesterType: "customer_user",
    requestTypes: ["access"],
    summary: "Copy of account profile and billing history.",
    ownerMemberId: priya.id,
    owner: priya,
    identityVerificationStatus: "verified",
    initialDueOn: "2026-12-01",
    effectiveDueOn: "2026-12-01",
    extensionApplied: false,
    extensionMonths: 0,
    clockPaused: false,
    totalPausedDays: 0,
    queueState: "overdue",
    outcome: null,
    respondedOn: null,
    answeredLate: false,
    closedAt: null,
    anonymisedAt: null,
    art19Applicable: false,
    art19NoticeStatus: "not_applicable",
    createdAt: "2026-11-01T09:00:00Z",
    updatedAt: "2026-11-02T10:00:00Z",
    ...overrides,
  };
}

function makeDetail(summary: DataSubjectRequestSummary, canReadPii: boolean): DataSubjectRequestDetail {
  return {
    ...summary,
    identityVerificationMethod: "Authenticated account session",
    identityVerifiedOn: "2026-11-02",
    extensionReason: null,
    extensionNotifiedOn: null,
    extendedDueOn: null,
    extensionNoticeDueOn: summary.initialDueOn,
    deadlineRuleSummary: "One calendar month from receipt under GDPR Art. 12(3).",
    pauses: [],
    activePause: null,
    steps: {
      intakeDone: true,
      verificationDone: true,
      assessmentDone: true,
      executionDone: false,
      deliveryDone: false,
    },
    art19RecipientsNote: null,
    art19NotifiedOn: null,
    thirdPartyRightsRedacted: false,
    refusalReason: null,
    refusalLegalBasis: null,
    responseEvidenceRef: null,
    effectiveDueOnAtClose: null,
    closedBy: null,
    anonymisedBy: null,
    createdBy: priya,
    updatedBy: priya,
    affectedSystems: [
      {
        scopeEntryId: "12",
        name: "Payments database",
        kind: "system",
        executionStatus: "pending",
        completedOn: null,
        note: null,
      },
    ],
    selectedEngagementIds: [],
    events: [],
    eventsTotal: 0,
    eventsNextBefore: null,
    ...(canReadPii
      ? {
        requesterDetails: {
          fullName: "Nadia Benali",
          contactEmail: "nadia@example.test",
          contactDetails: null,
          identifyingNotes: null,
        },
      }
      : {}),
  };
}

const overdueRow = makeSummary({
  id: "101",
  requesterRef: "DSR-2026-001",
  requestTypes: ["access"],
  queueState: "overdue",
  effectiveDueOn: "2026-12-01",
});

const dueSoonRow = makeSummary({
  id: "102",
  requesterRef: "DSR-2026-002",
  requestTypes: ["erasure"],
  summary: "Delete closed customer workspace account.",
  ownerMemberId: omar.id,
  owner: omar,
  identityVerificationStatus: "requested",
  queueState: "due_soon",
  receivedOn: "2026-11-10",
  initialDueOn: "2026-12-10",
  effectiveDueOn: "2026-12-10",
  art19Applicable: true,
  art19NoticeStatus: "pending",
});

const closedLateRow = makeSummary({
  id: "103",
  requesterRef: "DSR-2026-003",
  requestTypes: ["rectification"],
  summary: "Correct postal billing address.",
  queueState: "closed_late",
  receivedOn: "2026-09-15",
  initialDueOn: "2026-10-15",
  effectiveDueOn: "2026-10-15",
  outcome: "fulfilled",
  respondedOn: "2026-10-20",
  answeredLate: true,
  closedAt: "2026-10-20T16:00:00Z",
  art19Applicable: true,
  art19NoticeStatus: "sent",
});

const pageTwoRow = makeSummary({
  id: "99",
  requesterRef: "DSR-2026-000",
  requestTypes: ["portability"],
  summary: "Machine-readable export of uploaded documents.",
  queueState: "on_track",
  receivedOn: "2026-11-28",
  initialDueOn: "2026-12-28",
  effectiveDueOn: "2026-12-28",
});

function makePage(
  access: WorkspaceAccess,
  rows: DataSubjectRequestSummary[],
  overrides: Partial<DataSubjectRequestPage> = {},
): DataSubjectRequestPage {
  return {
    access,
    canReadRequesterDetails: access === privacyOperator,
    canManage: access === privacyOperator,
    settings: defaultSettings,
    counts: {
      total: 4,
      open: 3,
      onTrack: 1,
      dueSoon: 1,
      overdue: 1,
      closedOnTime: 0,
      closedLate: 1,
      eligibleForRetention: 0,
    },
    requests: rows,
    total: rows.length,
    nextBefore: null,
    ...overrides,
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

test("renders queue states, keeps filters in the URL across reload, and clears filters", async ({ page }) => {
  await mockSession(page, privacyOperator);
  const queries: string[] = [];

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    queries.push(url.search);
    const queueState = url.searchParams.get("queueState");
    const verificationStatus = url.searchParams.get("verificationStatus");
    const search = (url.searchParams.get("search") ?? "").toLowerCase();
    const all = [overdueRow, dueSoonRow, closedLateRow];
    const filtered = all.filter((row) => {
      if (queueState && row.queueState !== queueState) return false;
      if (verificationStatus && row.identityVerificationStatus !== verificationStatus) return false;
      if (search && !row.requesterRef.toLowerCase().includes(search) && !row.summary.toLowerCase().includes(search)) {
        return false;
      }
      return true;
    });
    return route.fulfill({ json: makePage(privacyOperator, filtered, { total: filtered.length }) });
  });

  await page.goto("/data-subject-requests");
  await expect(page.getByRole("heading", { name: "Privacy", level: 1, exact: true })).toBeVisible();

  const table = page.getByRole("table", { name: "Data subject requests" });
  await expect(table).toContainText("DSR-2026-001");
  await expect(table).toContainText("DSR-2026-002");
  await expect(table).toContainText("DSR-2026-003");
  await expect(table).toContainText("Overdue");
  await expect(table).toContainText("Due soon");
  await expect(table).toContainText("Closed late");
  // Dates render in the shared UTC display format rather than raw ISO strings.
  await expect(table).toContainText("1 Dec 2026");
  await expect(table).not.toContainText("2026-12-01");

  // Filter by the State dropdown to Overdue and verify URL persistence across reload.
  await page.getByRole("combobox", { name: "Queue state" }).click();
  await page.getByRole("option", { name: /^Overdue/ }).click();
  await expect(page).toHaveURL(/queueState=overdue/);
  await expect(table).toContainText("DSR-2026-001");
  await expect(table).not.toContainText("DSR-2026-002");

  // Add search term and reload; both filter params survive in URL and API query.
  await page.getByRole("searchbox", { name: "Search requests" }).fill("billing");
  await expect(page).toHaveURL(/queueState=overdue/);
  await expect(page).toHaveURL(/q=billing/);

  await page.reload();
  await expect(page).toHaveURL(/queueState=overdue/);
  await expect(page).toHaveURL(/q=billing/);
  await expect(table).toContainText("DSR-2026-001");
  expect(queries.some((qs) => qs.includes("queueState=overdue") && qs.includes("search=billing"))).toBe(true);

  // Clear filters removes URL query parameters and restores all rows.
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/privacy\/requests$/);
  await expect(table).toContainText("DSR-2026-002");
});

test("a search that hits a request's summary shows the summary from the match on that row", async ({ page }) => {
  await mockSession(page, privacyOperator);
  const marketingRow = makeSummary({
    id: "105",
    requesterRef: "DSR-2026-005",
    requestTypes: ["objection"],
    summary: "Customer wrote in twice. Stop all marketing emails to this address.",
    queueState: "on_track",
  });

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    const search = (new URL(route.request().url()).searchParams.get("search") ?? "").toLowerCase();
    const filtered = [overdueRow, dueSoonRow, marketingRow].filter(
      (row) => !search || row.requesterRef.toLowerCase().includes(search) || row.summary.toLowerCase().includes(search),
    );
    return route.fulfill({ json: makePage(privacyOperator, filtered, { total: filtered.length }) });
  });

  await page.goto("/data-subject-requests");
  const table = page.getByRole("table", { name: "Data subject requests" });
  const searchBox = page.getByRole("searchbox", { name: "Search requests" });
  await expect(table).toContainText("DSR-2026-005");
  await expect(table).not.toContainText("Stop all marketing emails");

  // The term is in the summary only: the row shows the sentence that holds it, and no other row shows a summary.
  await searchBox.fill("MARKETING");
  const row = table.getByRole("row").filter({ hasText: "DSR-2026-005" });
  await expect(row).toContainText("marketing emails to this address.");
  await expect(row).not.toContainText("Customer wrote in twice");
  await expect(table).not.toContainText("DSR-2026-001");

  // The term is in the reference, not the summary: the row is found by its title and shows no summary.
  await searchBox.fill("DSR-2026-005");
  await expect(row).toBeVisible();
  await expect(table).not.toContainText("DSR-2026-001");
  await expect(row).not.toContainText("Stop all marketing emails");

  // Clearing the search takes the summary line away again.
  await searchBox.fill("marketing");
  await expect(row).toContainText("marketing emails to this address.");
  await searchBox.fill("");
  await expect(table).toContainText("DSR-2026-001");
  await expect(table).not.toContainText("Stop all marketing emails");
});

test(
  "a search term late in a long summary is on the row's note line, inside the row",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    await mockSession(page, privacyOperator);
    const term = "retention schedule";
    const lateRow = makeSummary({
      id: "106",
      requesterRef: "DSR-2026-006",
      requestTypes: ["access"],
      summary: "Customer wrote in several times over the spring about invoices, delivery addresses, newsletter "
        + "preferences and the cookie banner on the shop, and then asked in a separate message to our support team, "
        + "which was forwarded twice before it reached privacy, what the retention schedule is for their order history.",
      queueState: "on_track",
    });
    await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
      route.fulfill({ json: makePage(privacyOperator, [lateRow], { total: 1 }) }),
    );

    await page.goto("/data-subject-requests");
    const row = page.getByRole("table", { name: "Data subject requests" }).getByRole("row").filter({ hasText: "DSR-2026-006" });
    await expect(row).toBeVisible();
    await expect(row).not.toContainText(term);

    await page.getByRole("searchbox", { name: "Search requests" }).fill(term.toUpperCase());
    const note = row.getByText(new RegExp(term, "i"));
    await expect(note).toBeVisible();
    await expect(note).toContainText(term);

    // The term is drawn inside the note's one line, and the note does not run past its row.
    const boxes = await note.evaluate((element, wanted) => {
      const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        const at = (node.textContent ?? "").toLowerCase().indexOf(wanted);
        if (at < 0) continue;
        const range = document.createRange();
        range.setStart(node, at);
        range.setEnd(node, at + wanted.length);
        const edges = (box: DOMRect) => ({ left: box.left, right: box.right, top: box.top, bottom: box.bottom });
        return {
          term: edges(range.getBoundingClientRect()),
          note: edges(element.getBoundingClientRect()),
          row: edges(element.closest("tr, [role='row']")!.getBoundingClientRect()),
        };
      }
      return null;
    }, term);
    expect(boxes).not.toBeNull();
    const { term: termBox, note: noteBox, row: rowBox } = boxes!;
    expect(termBox.right).toBeGreaterThan(termBox.left);
    expect(termBox.left).toBeGreaterThanOrEqual(noteBox.left - 1);
    expect(termBox.right).toBeLessThanOrEqual(noteBox.right + 1);
    expect(termBox.top).toBeGreaterThanOrEqual(noteBox.top - 1);
    expect(termBox.bottom).toBeLessThanOrEqual(noteBox.bottom + 1);
    expect(noteBox.right).toBeLessThanOrEqual(rowBox.right + 1);
  },
);

test("a summary with a capital that lower-cases to two characters still shows its match", async ({ page }) => {
  await mockSession(page, privacyOperator);
  const row = makeSummary({
    id: "107",
    requesterRef: "DSR-2026-007",
    requestTypes: ["objection"],
    summary: "İstanbul office asks us to stop marketing emails to this address.",
    queueState: "on_track",
  });
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: makePage(privacyOperator, [row], { total: 1 }) }),
  );

  await page.goto("/data-subject-requests");
  const line = page.getByRole("table", { name: "Data subject requests" }).getByRole("row").filter({ hasText: "DSR-2026-007" });
  const searchBox = page.getByRole("searchbox", { name: "Search requests" });
  await expect(line).toBeVisible();

  // The server lower-cases a character at a time, so "istanbul" finds "İstanbul" and the text after it is not shifted.
  await searchBox.fill("istanbul");
  await expect(line.getByText("İstanbul office asks us to stop marketing emails to this address.", { exact: true })).toBeVisible();
  await searchBox.fill("marketing");
  await expect(line).toContainText("…marketing emails to this address.");
});

const unableToVerifyRow = makeSummary({
  id: "104",
  requesterRef: "DSR-2026-004",
  requestTypes: ["portability"],
  identityVerificationStatus: "unable_to_verify",
  queueState: "on_track",
  receivedOn: "2026-11-20",
  initialDueOn: "2026-12-20",
  effectiveDueOn: "2026-12-20",
});

test("a request row names identity verification only while it blocks acceptance", { tag: "@narrow" }, async ({ page }) => {
  // A closed request never had its identity checked, so its row says so, as the record and the peek do.
  const closed = { outcome: "fulfilled", queueState: "closed_on_time", closedAt: "2026-11-20T16:00:00Z" } as const;
  const states = [
    { status: "requested", words: "Verification requested" },
    { status: "pending", words: "Verification pending" },
    { status: "unable_to_verify", words: "Unable to verify" },
    { status: "verified", words: null },
    { status: "not_needed", words: null },
    { status: "requested", words: "Not verified", closed },
    { status: "pending", words: "Not verified", closed },
  ] as const;
  const rows = states.map((state, index) =>
    makeSummary({
      id: String(200 + index),
      requesterRef: `DSR-2026-02${index}`,
      identityVerificationStatus: state.status,
      queueState: "on_track",
      ...("closed" in state ? state.closed : {}),
    }),
  );
  await mockSession(page, privacyOperator);
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: makePage(privacyOperator, rows, { total: rows.length }) }),
  );

  await page.goto("/data-subject-requests");
  const table = page.getByRole("table", { name: "Data subject requests" });

  for (const [index, state] of states.entries()) {
    const row = table
      .getByRole("row")
      .filter({ has: page.getByRole("link", { name: new RegExp(`DSR-2026-02${index}`) }) });
    await expect(row).toBeVisible();
    if (state.words) {
      await expect(row).toContainText(state.words);
      // A closed request is not waiting for a check.
      if ("closed" in state) await expect(row).not.toContainText(/Verification (?:pending|requested)/);
    } else {
      await expect(row).not.toContainText(/Verif/);
    }
  }
});

test("the Verification filter narrows the register and the API query, and Clear filters restores it", async ({ page }) => {
  await mockSession(page, privacyOperator);
  const queries: string[] = [];
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    queries.push(url.search);
    const verificationStatus = url.searchParams.get("verificationStatus");
    const rows = [overdueRow, dueSoonRow, unableToVerifyRow].filter(
      (row) => !verificationStatus || row.identityVerificationStatus === verificationStatus,
    );
    return route.fulfill({ json: makePage(privacyOperator, rows, { total: rows.length }) });
  });

  await page.goto("/data-subject-requests");
  const table = page.getByRole("table", { name: "Data subject requests" });
  await expect(table).toContainText("DSR-2026-001");
  await expect(table).toContainText("DSR-2026-002");
  await expect(table).toContainText("DSR-2026-004");

  await (await revealFilterCombobox(page, "Identity verification")).click();
  await page.getByRole("option", { name: "Requested", exact: true }).click();
  await expect(page).toHaveURL(/verificationStatus=requested/);
  await expect(table).toContainText("DSR-2026-002");
  await expect(table).not.toContainText("DSR-2026-001");
  await expect(table).not.toContainText("DSR-2026-004");
  expect(queries.some((query) => query.includes("verificationStatus=requested"))).toBe(true);

  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).not.toHaveURL(/verificationStatus/);
  await expect(table).toContainText("DSR-2026-001");
  await expect(table).toContainText("DSR-2026-004");
});

test("pages forward and back using URL cursors", async ({ page }) => {
  await mockSession(page, privacyOperator);

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "101") {
      return route.fulfill({ json: makePage(privacyOperator, [pageTwoRow], { total: 4, nextBefore: null }) });
    }
    return route.fulfill({
      json: makePage(privacyOperator, [overdueRow, dueSoonRow], { total: 4, nextBefore: "101" }),
    });
  });

  await page.goto("/data-subject-requests");
  const table = page.getByRole("table", { name: "Data subject requests" });
  await expect(table).toContainText("DSR-2026-001");

  const pagination = page.getByRole("navigation", { name: "Data subject request pages" });
  await pagination.getByRole("link", { name: /Next/i }).click();
  await expect(page).toHaveURL(/before=101/);
  await expect(table).toContainText("DSR-2026-000");

  await pagination.getByRole("link", { name: /Previous/i }).click();
  await expect(page).toHaveURL(/\/privacy\/requests$/);
  await expect(table).toContainText("DSR-2026-001");
});

test("keeps already-loaded rows under an error banner and recovers on Retry", async ({ page }) => {
  await mockSession(page, privacyOperator);
  let failFiltered = true;

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
    const queueState = new URL(route.request().url()).searchParams.get("queueState");
    if (queueState === "due_soon" && failFiltered) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    const rows = queueState === "due_soon" ? [dueSoonRow] : [overdueRow, dueSoonRow];
    return route.fulfill({ json: makePage(privacyOperator, rows, { total: rows.length }) });
  });

  await page.goto("/data-subject-requests");
  const table = page.getByRole("table", { name: "Data subject requests" });
  await expect(table).toContainText("DSR-2026-001");

  // Trigger a refresh that fails: previous rows remain visible under a warning status banner.
  await page.getByRole("combobox", { name: "Queue state" }).click();
  await page.getByRole("option", { name: /^Due soon/ }).click();
  const statusBanner = page.getByRole("status").filter({ hasText: /Could not refresh data subject requests/i });
  await expect(statusBanner).toBeVisible();
  await expect(table).toContainText("DSR-2026-001");

  // Retry succeeds and clears the warning banner.
  failFiltered = false;
  await statusBanner.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(statusBanner).toHaveCount(0);
  await expect(table).toContainText("DSR-2026-002");
});

test("opens peek drawer with link href to full record, navigates next/previous, and closes", async ({ page }) => {
  await mockSession(page, privacyOperator);

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: makePage(privacyOperator, [overdueRow, dueSoonRow], { total: 2 }) }),
  );
  await page.route(/\/api\/data-subject-requests\/101(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: privacyOperator,
        canReadRequesterDetails: true,
        canManage: true,
        settings: defaultSettings,
        request: makeDetail(overdueRow, true),
      },
    }),
  );
  await page.route(/\/api\/data-subject-requests\/102(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: privacyOperator,
        canReadRequesterDetails: true,
        canManage: true,
        settings: defaultSettings,
        request: makeDetail(dueSoonRow, true),
      },
    }),
  );

  await page.goto("/data-subject-requests");
  const firstLink = page.getByRole("table", { name: "Data subject requests" }).getByRole("link", { name: /DSR-2026-001/ });
  await expect(firstLink).toHaveAttribute("href", /peek=dsr(%3A|:)101/);
  await firstLink.click();

  await expect(page).toHaveURL(/peek=dsr(%3A|:)101/);
  const peek = page.getByRole("dialog", { name: /DSR-2026-001/ });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("1 affected system");
  await expect(peek.getByRole("button", { name: "Record response", exact: true })).toBeVisible();
  const fullRecordLink = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(fullRecordLink).toHaveAttribute("href", /\/privacy\/requests\?.*request=101/);

  // Step to the next request inside the peek via header Next button, then back via K shortcut.
  await peek.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page).toHaveURL(/peek=dsr(%3A|:)102/);
  const secondPeek = page.getByRole("dialog", { name: /DSR-2026-002/ });
  await expect(secondPeek).toBeVisible();
  await expect(secondPeek.getByRole("link", { name: "Open full record", exact: true })).toHaveAttribute(
    "href",
    /\/privacy\/requests\?.*request=102/,
  );

  await page.keyboard.press("k");
  await expect(page).toHaveURL(/peek=dsr(%3A|:)101/);
  await expect(page.getByRole("dialog", { name: /DSR-2026-001/ })).toBeVisible();
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/peek=dsr(%3A|:)102/);
  await expect(secondPeek).toBeVisible();

  // Opening Log request hides DsrPeekDrawer so only one drawer is visible; cancelling restores the peek (348-14).
  const logRequestButton = page.getByRole("button", { name: "Log request", exact: true });
  await logRequestButton.focus();
  await page.keyboard.press("Enter");
  const createDrawer = page.getByRole("dialog", { name: "Log data subject request" });
  await expect(createDrawer).toBeVisible();
  await expect(secondPeek).toHaveCount(0);
  await createDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(createDrawer).toHaveCount(0);
  await expect(secondPeek).toBeVisible();

  // Escape closes the peek and removes peek from the URL while keeping the register mounted.
  await page.keyboard.press("Escape");
  await expect(secondPeek).toHaveCount(0);
  await expect(page).not.toHaveURL(/peek=/);
  await expect(page.getByRole("table", { name: "Data subject requests" })).toBeVisible();
});

test("triggers pseudonymised period export and renders the timeliness summary", async ({ page }) => {
  await mockSession(page, privacyOperator);

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: makePage(privacyOperator, [overdueRow, closedLateRow], { total: 2 }) }),
  );

  const exportPayloads: unknown[] = [];
  const exportReply: Omit<DsrPeriodExport, "fileName" | "rawJson"> = {
    formatVersion: 1,
    pseudonymisedOnly: true,
    workspaceId: "northwind",
    periodFrom: "2026-10-01",
    periodUntil: "2026-12-31",
    exportedAt: "2026-12-06T12:00:00Z",
    timelinessSummary: {
      totalReceived: 2,
      closedTotal: 1,
      closedOnTime: 0,
      closedLate: 1,
      openOnTrack: 0,
      openDueSoon: 0,
      openOverdue: 1,
      extendedCount: 0,
      pausedCount: 0,
      anonymisedCount: 0,
      onTimeRatePercent: 0,
    },
    rows: [
      {
        id: "101",
        requesterRef: "DSR-2026-001",
        receivedOn: "2026-11-01",
        intakeChannel: "email",
        processingRole: "controller",
        requesterType: "customer_user",
        requestTypes: ["access"],
        identityVerificationStatus: "verified",
        initialDueOn: "2026-12-01",
        effectiveDueOn: "2026-12-01",
        extendedDueOn: null,
        extensionMonths: 0,
        extensionNotifiedOn: null,
        totalPausedDays: 0,
        queueState: "overdue",
        outcome: null,
        respondedOn: null,
        answeredLate: false,
        anonymisedAt: null,
        art19Applicable: false,
        art19NoticeStatus: "not_applicable",
        responseEvidenceRef: null,
      },
    ],
  };

  await page.route("**/api/data-subject-requests/export", (route) => {
    exportPayloads.push(route.request().postDataJSON());
    return route.fulfill({
      status: 200,
      headers: {
        "content-type": "application/json",
        "content-disposition": 'attachment; filename="dsr-q4-2026.json"',
      },
      json: exportReply,
    });
  });

  await page.goto("/data-subject-requests");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Export data subject requests" });
  await expect(dialog).toBeVisible();

  // Same-day inclusive export (periodFrom === periodUntil) is accepted.
  await dialog.getByLabel(/^Period start \(UTC\)/).fill("2026-11-01");
  await dialog.getByLabel(/^Period end \(UTC\)/).fill("2026-11-01");
  await dialog.getByRole("button", { name: "Export pseudonymized log", exact: true }).click();
  await expect(dialog).toContainText("dsr-q4-2026.json");
  await expect(dialog).toContainText("1 request");
  await expect(dialog).toContainText("0 on track");
  await expect(dialog.getByRole("button", { name: "Download JSON", exact: true })).toBeVisible();
  expect(exportPayloads).toHaveLength(1);
  expect(exportPayloads[0]).toMatchObject({
    workspaceId: "northwind",
    memberId: "priya-shah",
    periodFrom: "2026-11-01",
    periodUntil: "2026-11-01",
  });
});

test("hides due-soon queue controls and retention run when unset, and saves or clears retention period", async ({ page }) => {
  await mockSession(page, privacyOperator);
  let settings: { dueSoonDays: number | null; retentionDays: number | null; updatedAt: string | null } = {
    ...unsetSettings,
  };
  const settingsPuts: Array<Record<string, unknown>> = [];

  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({
      json: makePage(privacyOperator, [overdueRow, closedLateRow], {
        settings,
        counts: {
          total: 2,
          open: 1,
          onTrack: 0,
          dueSoon: 0,
          overdue: 1,
          closedOnTime: 0,
          closedLate: 1,
          eligibleForRetention: 0,
        },
        total: 2,
      }),
    }),
  );
  await page.route("**/api/data-subject-requests/settings", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    settingsPuts.push(body);
    settings = {
      dueSoonDays: null,
      retentionDays: (body.retentionDays as number | null) ?? null,
      updatedAt: "2026-12-06T12:00:00Z",
    };
    return route.fulfill({ json: { access: privacyOperator, settings } });
  });

  await page.goto("/data-subject-requests");
  // Without a notification due-soon window, the Due soon option is absent.
  await page.getByRole("combobox", { name: "Queue state" }).click();
  await expect(page.getByRole("option", { name: /^Due soon/ })).toHaveCount(0);
  await expect(page.getByRole("option", { name: /^Overdue/ })).toBeVisible();
  await page.keyboard.press("Escape");

  // Without a retention period configured, Run retention anonymization is hidden from the header menu.
  await page.getByRole("button", { name: "More data subject request actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Run retention anonymization" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Retention settings" }).click();

  const dialog = page.getByRole("dialog", { name: "Retention settings" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("currently not set");
  await dialog.getByRole("textbox", { name: /^Closed-request retention/ }).fill("180");
  await dialog.getByRole("button", { name: "Save settings", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(settingsPuts[0]).toMatchObject({ retentionDays: 180 });

  // Once retentionDays is configured, Run retention anonymization appears in the menu; clearing sends null.
  await page.getByRole("button", { name: "More data subject request actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Run retention anonymization" })).toBeVisible();
  await page.getByRole("menuitem", { name: "Retention settings" }).click();
  const secondDialog = page.getByRole("dialog", { name: "Retention settings" });
  await secondDialog.getByRole("textbox", { name: /^Closed-request retention/ }).fill("");
  await secondDialog.getByRole("button", { name: "Save settings", exact: true }).click();
  await expect(secondDialog).toHaveCount(0);
  expect(settingsPuts[1]).toMatchObject({ retentionDays: null });
});

test("enforces role boundaries: non-privacy admin redaction, reviewer pseudonymised view, and participant refusal", async ({ page }) => {
  // 1. Non-privacy operator sees counts and pseudonymous rows only, with no create or settings actions.
  await mockSession(page, nonPrivacyAdmin);
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({
      json: makePage(nonPrivacyAdmin, [overdueRow], {
        canReadRequesterDetails: false,
        canManage: false,
        total: 1,
      }),
    }),
  );

  await page.goto("/data-subject-requests");
  await expect(page.getByRole("table", { name: "Data subject requests" })).toContainText("DSR-2026-001");
  await expect(page.getByRole("button", { name: "Log request", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More data subject request actions", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Export", exact: true })).toBeVisible();

  // 2. Reviewer sees only engagement-scoped pseudonymised rows, read-only.
  await page.unrouteAll();
  await mockSession(page, reviewer);
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({
      json: makePage(reviewer, [closedLateRow], {
        canReadRequesterDetails: false,
        canManage: false,
        total: 1,
      }),
    }),
  );

  await page.goto("/data-subject-requests");
  await expect(page.getByRole("table", { name: "Data subject requests" })).toContainText("DSR-2026-003");
  await expect(page.getByRole("button", { name: "Log request", exact: true })).toHaveCount(0);

  // 3. Participant is blocked at the route guard and never calls the DSR API.
  await page.unrouteAll();
  await mockSession(page, participant);
  let apiCalls = 0;
  await page.route(/\/api\/data-subject-requests/, (route) => {
    apiCalls += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/data-subject-requests");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  expect(apiCalls).toBe(0);
});

test("at 1024 px with scrollbars that take up width, the register settles on one layout whether or not its height brings up the page's scrollbar", async ({ playwright, baseURL }) => {
  // Headless Chromium hides scrollbars unless told not to; a desktop browser with classic scrollbars shows them.
  const browser = await playwright.chromium.launch({ ignoreDefaultArgs: ["--hide-scrollbars"] });
  try {
    const page = await browser.newPage({ baseURL, viewport: { width: 1024, height: 768 } });
    const errors: string[] = [];
    page.on("pageerror", (error) => errors.push(error.message));
    // React's update-depth limit: "Maximum update depth exceeded", minified as error 185 in the production build.
    page.on("console", (message) => {
      if (message.type() === "error" && /Maximum update depth|errors\/185\b/.test(message.text())) errors.push(message.text());
    });
    await mockSession(page, privacyOperator);
    // One long unbroken word in a request reference does not fit the wide Request column, so the register stacks.
    const longRefRow = { ...closedLateRow, requesterRef: "DSR-2026-customer_workspace_billing_history_export_archive" };
    await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
      route.fulfill({ json: makePage(privacyOperator, [overdueRow, dueSoonRow, longRefRow], { total: 3 }) }));

    await page.goto("/data-subject-requests");
    const table = page.getByRole("table", { name: "Data subject requests" });
    const columns = async () => (await table.count()) === 0 ? 0 : table.evaluate((element) =>
      [...(element.querySelector(":scope > tbody > tr")?.children ?? [])].filter((cell) => cell.getClientRects().length > 0).length);
    // The register settles stacked: the wide table does not fit, scrollbar or not.
    const settled = async () => ({ errors: [...errors], columns: await columns() });
    await expect.poll(settled).toEqual({ errors: [], columns: 1 });
    const scrollbarWidth = await page.evaluate(() => {
      const box = document.createElement("div");
      box.style.cssText = "overflow:scroll;width:100px;height:100px;position:absolute";
      document.body.append(box);
      const width = box.offsetWidth - box.clientWidth;
      box.remove();
      return width;
    });
    expect(scrollbarWidth).toBeGreaterThan(0);

    // The window height at which the stacked list just fits the page's scroll box. The wide table is
    // taller, so showing it brings up the scrollbar, which takes width from the register.
    const fitHeight = await table.evaluate((element) => {
      let scroller = element.parentElement;
      while (scroller && !["auto", "scroll"].includes(window.getComputedStyle(scroller).overflowY)) scroller = scroller.parentElement;
      if (!scroller) return window.innerHeight;
      return window.innerHeight - scroller.clientHeight + scroller.scrollHeight;
    });
    await page.setViewportSize({ width: 1024, height: fitHeight });
    await page.reload();
    await expect(table).toContainText("DSR-2026-customer_workspace_billing_history_export_archive");
    await expect.poll(settled).toEqual({ errors: [], columns: 1 });
  } finally {
    await browser.close();
  }
});
