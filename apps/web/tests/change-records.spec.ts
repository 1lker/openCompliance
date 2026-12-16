import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { decodeChangeRecord } from "../src/change-records/transport";
import type {
  ChangeEvidenceDocument,
  ChangeHistoryEvent,
  ChangeRecord,
  ChangeSettings,
} from "../src/change-records/types";
import { openOverflowFilters, revealFilterCombobox, revealFilterField } from "./support/filterBar";
import { person } from "./support/people";
import { settleReads } from "./support/settledReads";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const administratorOnly: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "ada-chen",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
};

const participant: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marco-alvarez",
  role: "participant",
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const tester: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "lena-fischer",
  role: "tester",
};

const priya = person("priya-shah", "Priya Shah");
const marco = person("marco-alvarez", "Marco Alvarez");
const omar = person("omar-haddad", "Omar Haddad");

const defaultSettings: ChangeSettings = {
  emergencyApprovalWindowHours: null,
  updatedAt: null,
  updatedBy: null,
};

const unapprovedNormalChange: ChangeRecord = {
  id: "101",
  title: "Update production egress firewall allowlist",
  description: "Open TCP 443 to payment processor webhook endpoints.",
  systemScopeEntryId: "12",
  systemName: "Payments production VPC",
  systemKind: "environment",
  category: "cloud-console-and-iam",
  changeType: "normal",
  state: "implemented_without_approval",
  implementedWithoutApproval: true,
  requesterMemberId: marco.id,
  requester: marco,
  plannedAt: "2026-12-03T10:00:00Z",
  actualAt: "2026-12-03T10:15:00Z",
  riskImpactNote: "Touches production egress firewall rules for outbound payment webhooks.",
  testingNote: "Verified rule syntax in staging VPC security group.",
  rollbackPlan: "Remove egress rule ID sg-rule-4430 and restore prior security group baseline.",
  linkedTicketRef: "OPS-412",
  checklist: [true, true, true, false, true, false],
  source: "manual",
  sourceName: null,
  importedAt: null,
  externalRef: null,
  submittedAt: "2026-12-03T09:00:00Z",
  submittedBy: marco,
  approvedAt: null,
  approvedBy: null,
  approvalNote: null,
  rejectedAt: null,
  rejectedBy: null,
  rejectionReason: null,
  implementedAt: "2026-12-03T10:20:00Z",
  implementedBy: priya,
  outcome: "successful",
  implementationNotes: "Applied directly in AWS console during webhook cutover.",
  closedAt: null,
  closedBy: null,
  closureNote: null,
  emergencyApprovalWindowHours: null,
  emergencyApprovalDueAt: null,
  emergencyApprovalStatus: "not_applicable",
  evidenceDocumentCount: 1,
  createdAt: "2026-12-03T08:45:00Z",
  updatedAt: "2026-12-03T10:20:00Z",
};

const awaitingApprovalOtherRequester: ChangeRecord = {
  ...unapprovedNormalChange,
  id: "102",
  title: "Rotate Okta SAML signing certificate",
  description: "Roll over the SAML signing certificate for the HR SSO application.",
  systemScopeEntryId: "14",
  systemName: "Corporate Identity Provider",
  systemKind: "system",
  category: "idp-and-sso-policies",
  changeType: "normal",
  state: "awaiting_approval",
  implementedWithoutApproval: false,
  requesterMemberId: marco.id,
  requester: marco,
  plannedAt: "2026-12-05T14:00:00Z",
  actualAt: null,
  linkedTicketRef: "IAM-89",
  checklist: [true, true, true, false, false, false],
  source: "csv_import",
  sourceName: "Jira",
  importedAt: "2026-12-04T09:00:00Z",
  externalRef: "IAM-89",
  implementedAt: null,
  implementedBy: null,
  outcome: null,
  implementationNotes: null,
  evidenceDocumentCount: 0,
  createdAt: "2026-12-04T09:00:00Z",
  updatedAt: "2026-12-04T09:00:00Z",
};

const awaitingApprovalOwnRequest: ChangeRecord = {
  ...awaitingApprovalOtherRequester,
  id: "103",
  title: "Tighten S3 backup bucket lifecycle policy",
  requesterMemberId: priya.id,
  requester: priya,
  source: "automation_api",
  sourceName: "Terraform drift sync",
  importedAt: null,
  externalRef: "tf-2026-12-05",
};

const secondPageChange: ChangeRecord = {
  ...awaitingApprovalOtherRequester,
  id: "100",
  title: "Update DNS CAA record for northwind.example",
  category: "dns-tls-and-email-auth",
  changeType: "standard",
  state: "approved",
  approvedAt: "2026-12-02T11:00:00Z",
  approvedBy: null,
  requesterMemberId: omar.id,
  requester: omar,
};

const linkedEvidence: ChangeEvidenceDocument = {
  documentId: "501",
  title: "Firewall before and after rule export",
  classification: "internal",
  fileName: "egress-rules-2026-12-03.pdf",
  version: 2,
  digest: `sha256:${"a".repeat(64)}`,
  linkedAt: "2026-12-03T10:20:00Z",
  linkedBy: priya,
};

const changeHistory: ChangeHistoryEvent[] = [
  {
    id: "2",
    action: "implemented_without_approval",
    actor: priya,
    occurredAt: "2026-12-03T10:20:00Z",
    fromState: "awaiting_approval",
    toState: "implemented_without_approval",
    note: "Applied directly in AWS console during webhook cutover.",
  },
  {
    id: "1",
    action: "created",
    actor: marco,
    occurredAt: "2026-12-03T08:45:00Z",
    fromState: null,
    toState: "draft",
    note: null,
  },
];

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

async function mockChangeRoutes(
  page: Page,
  access: WorkspaceAccess,
  options: {
    pages?: (params: URLSearchParams) => {
      changes: ChangeRecord[];
      total: number;
      nextAfter: string | null;
      hasMore?: boolean;
      status?: number;
    };
    settings?: ChangeSettings;
    details?:
      | Record<
        string,
        {
          change: ChangeRecord;
          evidenceDocuments?: ChangeEvidenceDocument[];
          history?: ChangeHistoryEvent[];
          nextHistoryBefore?: string | null;
          status?: number;
        }
      >
      | ((
        id: string,
        before: string | null,
      ) => {
        change: ChangeRecord;
        evidenceDocuments?: ChangeEvidenceDocument[];
        history?: ChangeHistoryEvent[];
        nextHistoryBefore?: string | null;
        status?: number;
      } | undefined);
  } = {},
) {
  const listRequests: URLSearchParams[] = [];
  const detailRequests: Array<{ id: string; before: string | null }> = [];

  await page.route(/\/api\/changes(?:\?|$)/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const url = new URL(route.request().url());
    listRequests.push(url.searchParams);
    const result = options.pages?.(url.searchParams) ?? {
      changes: [unapprovedNormalChange, awaitingApprovalOtherRequester],
      total: 2,
      nextAfter: null,
    };
    if (result.status && result.status >= 400) {
      return route.fulfill({ status: result.status, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: {
        access,
        changes: result.changes,
        total: result.total,
        nextAfter: result.nextAfter,
        hasMore: result.hasMore ?? result.nextAfter !== null,
        settings: options.settings ?? defaultSettings,
      },
    });
  });

  await page.route(/\/api\/changes\/([^/?]+)(?:\?|$)/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const url = new URL(route.request().url());
    const match = /\/api\/changes\/([^/?]+)/.exec(url.pathname);
    const id = match?.[1] ?? "";
    if (id === "systems" || id === "settings") return route.fallback();
    const before = url.searchParams.get("before");
    detailRequests.push({ id, before });
    const detail = typeof options.details === "function"
      ? options.details(id, before)
      : options.details?.[id];
    if (!detail) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if ("status" in detail && detail.status && detail.status >= 400) {
      return route.fulfill({ status: detail.status, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: {
        access,
        change: detail.change,
        evidenceDocuments: detail.evidenceDocuments ?? [],
        history: detail.history ?? [],
        nextHistoryBefore: detail.nextHistoryBefore ?? null,
      },
    });
  });

  return { listRequests, detailRequests };
}

test("persists period and facet filters in the URL across reload and clears them", async ({ page }) => {
  await mockSession(page, operator);
  const { listRequests } = await mockChangeRoutes(page, operator, {
    pages: (params) => {
      const state = params.get("state");
      const source = params.get("source");
      const q = (params.get("q") ?? "").toLowerCase();
      const all = [unapprovedNormalChange, awaitingApprovalOtherRequester];
      const filtered = all.filter((item) =>
        (!state || item.state === state)
        && (!source || item.source === source)
        && (!q || item.title.toLowerCase().includes(q)),
      );
      return { changes: filtered, total: filtered.length, nextAfter: null };
    },
  });

  await page.goto("/changes");
  await expect(page.getByRole("heading", { level: 1, name: "Changes" })).toBeVisible();
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();

  await page.getByLabel("Search changes").fill("firewall");
  const fromInput = await revealFilterField(page, "Period from (UTC)");
  const toInput = page.getByLabel("Period to (UTC)", { exact: true });
  await fromInput.click();
  await fromInput.fill("2026-12-01");
  await expect(page).toHaveURL((url) => url.searchParams.get("from") === "2026-12-01");
  // Editing the first period date preserves focus on the input.
  await expect(fromInput).toBeFocused();
  // Clearing the only active period date leaves both date fields in place for continued editing.
  await page.getByRole("button", { name: "Clear Period from (UTC)", exact: true }).click();
  await expect(page).toHaveURL((url) => !url.searchParams.has("from") && !url.searchParams.has("to"));
  await expect(fromInput).toBeVisible();
  await expect(toInput).toBeVisible();

  await fromInput.fill("2026-12-01");
  await toInput.fill("2026-12-31");

  const selectChangeFilter = async (name: string, option: string) => {
    const combo = await revealFilterCombobox(page, name);
    await combo.click();
    await page.getByRole("option", { name: option }).click();
  };

  await selectChangeFilter("State", "Implemented without approval");
  await selectChangeFilter("Type", "Normal");
  await selectChangeFilter("Category", "Cloud console & IAM");
  await selectChangeFilter("Source", "Manual");

  await expect(page).toHaveURL((url) =>
    url.pathname === "/changes"
    && url.searchParams.get("q") === "firewall"
    && url.searchParams.get("from") === "2026-12-01"
    && url.searchParams.get("to") === "2026-12-31"
    && url.searchParams.get("state") === "implemented_without_approval"
    && url.searchParams.get("type") === "normal"
    && url.searchParams.get("category") === "cloud-console-and-iam"
    && url.searchParams.get("source") === "manual",
  );
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  await expect(page.getByRole("link", { name: awaitingApprovalOtherRequester.title })).toHaveCount(0);

  await page.reload();
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  await expect(page.getByRole("link", { name: awaitingApprovalOtherRequester.title })).toHaveCount(0);
  // Reloading a URL with active period params restores both dates in the toolbar's date fields.
  await openOverflowFilters(page);
  await expect(page.getByLabel("Period from (UTC)", { exact: true })).toHaveValue("1 Dec 2026");
  await expect(page.getByLabel("Period to (UTC)", { exact: true })).toHaveValue("31 Dec 2026");
  await page.keyboard.press("Escape");
  const lastQuery = listRequests.at(-1)!;
  expect(lastQuery.get("from")).toBe("2026-12-01");
  expect(lastQuery.get("to")).toBe("2026-12-31");
  expect(lastQuery.get("state")).toBe("implemented_without_approval");
  expect(lastQuery.get("changeType")).toBe("normal");
  expect(lastQuery.get("category")).toBe("cloud-console-and-iam");
  expect(lastQuery.get("source")).toBe("manual");
  expect(lastQuery.get("q")).toBe("firewall");

  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL("/changes");
  await expect(page.getByRole("link", { name: awaitingApprovalOtherRequester.title })).toBeVisible();
});

test("an active period date counts toward the toolbar's Filters button", async ({ page }) => {
  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: () => ({ changes: [unapprovedNormalChange], total: 1, nextAfter: null }),
  });

  await page.goto("/changes?from=2026-12-01");
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  const filters = page.getByRole("search", { name: "Filter changes" }).getByRole("button", { name: "Filters (1)", exact: true });
  await expect(filters).toBeVisible();

  // Folded into the popover, the date fields show their labels; a hidden label is a 1 px box.
  await filters.click();
  for (const name of ["Period from (UTC)", "Period to (UTC)"]) {
    await expect(page.getByLabel(name, { exact: true })).toBeVisible();
    const label = await page.locator("label", { hasText: name }).boundingBox();
    expect(label?.height ?? 0).toBeGreaterThan(1);
  }
});

test("the change peek has no Time fact when an emergency change has no planned date", async ({ page }) => {
  const emergencyWithoutDate: ChangeRecord = {
    ...awaitingApprovalOtherRequester,
    id: "303",
    title: "Emergency firewall isolation without a planned date",
    changeType: "emergency",
    plannedAt: null,
    actualAt: null,
    approvedAt: null,
    emergencyApprovalDueAt: null,
    emergencyApprovalStatus: "not_applicable",
  };
  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: () => ({ changes: [emergencyWithoutDate], total: 1, nextAfter: null }),
    details: { "303": { change: emergencyWithoutDate } },
  });

  await page.goto("/changes?peek=change%3A303");
  const peek = page.getByRole("dialog", { name: emergencyWithoutDate.title });
  await expect(peek.getByText("Category", { exact: true })).toBeVisible();
  await expect(peek.getByText("Time", { exact: true })).toHaveCount(0);
});

test("an old register link that names only a cursor keeps the newest-first page it named", async ({ page }) => {
  await mockSession(page, operator);
  const { listRequests } = await mockChangeRoutes(page, operator, {
    pages: (params) => params.get("after") === "102"
      ? { changes: [secondPageChange], total: 3, nextAfter: null }
      : { changes: [unapprovedNormalChange, awaitingApprovalOtherRequester], total: 3, nextAfter: "102" },
  });

  await page.goto("/changes?after=102");
  await expect(page.getByRole("link", { name: secondPageChange.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sort: Newest first" })).toBeVisible();
  expect(listRequests.at(-1)?.get("after")).toBe("102");
  expect(listRequests.at(-1)?.get("sort")).toBeNull();

  const pagination = page.getByRole("navigation", { name: "Change register pages" });
  await pagination.getByRole("link", { name: /previous/i }).or(pagination.getByRole("button", { name: /previous/i })).first().click();
  await expect(page).toHaveURL("/changes?sort=newest");
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
});

test("pages forward and backward through cursor pagination and keeps loaded rows under a warning banner on refresh failure", async ({ page }) => {
  await mockSession(page, operator);
  let failFilteredRefresh = true;
  await mockChangeRoutes(page, operator, {
    pages: (params) => {
      if (params.get("state") === "awaiting_approval") {
        if (failFilteredRefresh) return { changes: [], total: 0, nextAfter: null, status: 500 };
        return { changes: [awaitingApprovalOtherRequester], total: 1, nextAfter: null };
      }
      if (params.get("after") === "102") {
        return { changes: [secondPageChange], total: 3, nextAfter: null };
      }
      return {
        changes: [unapprovedNormalChange, awaitingApprovalOtherRequester],
        total: 3,
        nextAfter: "102",
      };
    },
  });

  await page.goto("/changes?sort=newest");
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  const pagination = page.getByRole("navigation", { name: "Change register pages" });
  const nextControl = pagination.getByRole("link", { name: /next/i }).or(pagination.getByRole("button", { name: /next/i })).first();
  await expect(nextControl).toBeVisible();
  await nextControl.click();

  await expect(page).toHaveURL((url) => url.searchParams.get("after") === "102" && url.searchParams.get("page") === "2" && !url.searchParams.has("sort"));
  await expect(page.getByRole("link", { name: secondPageChange.title })).toBeVisible();

  const prevControl = pagination.getByRole("link", { name: /previous/i }).or(pagination.getByRole("button", { name: /previous/i })).first();
  await prevControl.click();
  await expect(page).toHaveURL("/changes?sort=newest");
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();

  // Refresh failure keeps loaded rows visible under a warning banner and recovers on Retry.
  await page.getByRole("combobox", { name: "State" }).click();
  await page.getByRole("option", { name: "Awaiting approval" }).click();
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();

  failFilteredRefresh = false;
  await retry.click();
  await expect(retry).toHaveCount(0);
  await expect(page.getByRole("link", { name: awaitingApprovalOtherRequester.title })).toBeVisible();
});

test("opens peek from row title href, moves with Next and K, closes on Back, and links to full record", async ({ page }) => {
  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: () => ({
      changes: [awaitingApprovalOtherRequester, unapprovedNormalChange],
      total: 2,
      nextAfter: null,
    }),
    details: {
      "102": { change: awaitingApprovalOtherRequester, evidenceDocuments: [], history: [] },
      "101": { change: unapprovedNormalChange, evidenceDocuments: [linkedEvidence], history: changeHistory },
    },
  });

  await page.goto("/changes");
  const firstLink = page.getByRole("link", { name: awaitingApprovalOtherRequester.title });
  await expect(firstLink).toHaveAttribute("href", "/changes?peek=change%3A102");
  await firstLink.click();

  await expect(page).toHaveURL("/changes?peek=change%3A102");
  await expect(firstLink).toHaveAttribute("aria-current", "true");

  const peek = page.getByRole("dialog", { name: awaitingApprovalOtherRequester.title });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toHaveAttribute("href", "/changes/102");
  await expect(peek.getByRole("button", { name: "Approve change", exact: true })).toBeVisible();

  await peek.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page).toHaveURL("/changes?peek=change%3A101");
  const secondPeek = page.getByRole("dialog", { name: unapprovedNormalChange.title });
  await expect(secondPeek).toBeVisible();
  await expect(secondPeek.getByRole("button", { name: "Close change", exact: true })).toBeVisible();

  // Keyboard K moves back to the previous record in place (replace history).
  await page.keyboard.press("k");
  await expect(page).toHaveURL("/changes?peek=change%3A102");
  await expect(page.getByRole("dialog", { name: awaitingApprovalOtherRequester.title })).toBeVisible();

  // Browser Back closes the peek cleanly and restores the register URL.
  await page.goBack();
  await expect(page).toHaveURL("/changes");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("renders full record page with preserved breadcrumb, URL-backed tabs, history cursor pagination, and invalid-ID protection", async ({ page }) => {
  const pageOneHistory: ChangeHistoryEvent[] = [
    {
      id: "31",
      action: "closed",
      actor: priya,
      occurredAt: "2026-12-05T10:00:00Z",
      fromState: "implemented",
      toState: "closed",
      note: "Final page 1 event.",
    },
  ];
  const pageTwoHistory: ChangeHistoryEvent[] = [
    {
      id: "1",
      action: "created",
      actor: marco,
      occurredAt: "2026-12-01T08:00:00Z",
      fromState: null,
      toState: "draft",
      note: "Initial page 2 event.",
    },
  ];

  await mockSession(page, operator);
  const { detailRequests } = await mockChangeRoutes(page, operator, {
    details: (id, before) => {
      if (id !== "101") return undefined;
      if (before === "30") {
        return {
          change: unapprovedNormalChange,
          evidenceDocuments: [linkedEvidence],
          history: pageTwoHistory,
          nextHistoryBefore: null,
        };
      }
      return {
        change: unapprovedNormalChange,
        evidenceDocuments: [linkedEvidence],
        history: pageOneHistory,
        nextHistoryBefore: "30",
      };
    },
  });

  await page.goto("/changes/101?state=implemented_without_approval");
  await expect(page.getByRole("heading", { level: 1, name: unapprovedNormalChange.title })).toBeVisible();
  const crumbs = page.getByRole("navigation", { name: "Change navigation" });
  await expect(crumbs.getByRole("link", { name: "Changes", exact: true }))
    .toHaveAttribute("href", "/changes?state=implemented_without_approval");

  await expect(page.getByRole("region", { name: "Approval and rollback checklist" })).toBeVisible();
  await expect(page.getByText("OPS-412", { exact: true })).toBeVisible();

  await page.getByRole("tab", { name: /Implementation/ }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/changes/101" && url.searchParams.get("tab") === "implementation");
  await expect(page.getByText(linkedEvidence.title, { exact: true })).toBeVisible();

  await page.reload();
  await expect(page.getByRole("tab", { name: /Implementation/ })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByText(linkedEvidence.title, { exact: true })).toBeVisible();

  // History tab paginates via nextHistoryBefore cursor using Pagination.
  await page.getByRole("tab", { name: /History/ }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/changes/101" && url.searchParams.get("tab") === "history");
  await expect(page.getByRole("region", { name: "Audit timeline" })).toBeVisible();
  await expect(page.getByText("Final page 1 event.", { exact: true })).toBeVisible();
  const pagination = page.getByRole("navigation", { name: "Change history pages" });
  await expect(pagination).toBeVisible();
  await pagination.getByRole("button", { name: /next/i }).click();
  await expect(page.getByText("Initial page 2 event.", { exact: true })).toBeVisible();
  expect(detailRequests.some((req) => req.id === "101" && req.before === "30")).toBe(true);
  await pagination.getByRole("button", { name: /previous/i }).click();
  await expect(page.getByText("Final page 1 event.", { exact: true })).toBeVisible();

  // Malformed ID renders not-found state without sending an API request.
  const callsBefore = detailRequests.length;
  await page.goto("/changes/not-a-change");
  await expect(page.getByRole("heading", { level: 2, name: "Change record not found" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to changes", exact: true })).toHaveAttribute("href", "/changes");
  expect(detailRequests.length).toBe(callsBefore);
});

test("enforces role visibility and independent approval boundaries across operator, participant, reviewer, and tester", async ({ page }) => {
  // 1. Operator cannot self-approve their own requested change.
  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: () => ({ changes: [awaitingApprovalOwnRequest], total: 1, nextAfter: null }),
    details: { "103": { change: awaitingApprovalOwnRequest } },
  });
  await page.goto("/changes/103");
  await expect(page.getByRole("heading", { level: 1, name: awaitingApprovalOwnRequest.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve change", exact: true })).toHaveCount(0);

  // 2. Participant can request changes, cannot import CSV, configure settings, or approve.
  await page.unrouteAll();
  await mockSession(page, participant);
  await mockChangeRoutes(page, participant, {
    pages: () => ({ changes: [awaitingApprovalOtherRequester], total: 1, nextAfter: null }),
    details: { "102": { change: awaitingApprovalOtherRequester } },
  });
  await page.goto("/changes");
  await expect(page.getByRole("button", { name: "New change", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Import CSV", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More change register actions", exact: true })).toHaveCount(0);
  await page.goto("/changes/102");
  await expect(page.getByRole("button", { name: "Approve change", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record implementation", exact: true })).toHaveCount(0);

  // 3. Reviewer sees sampled-only empty register with no mutation actions.
  await page.unrouteAll();
  await mockSession(page, reviewer);
  await mockChangeRoutes(page, reviewer, {
    pages: () => ({ changes: [], total: 0, nextAfter: null }),
  });
  await page.goto("/changes");
  await expect(page.getByRole("heading", { level: 1, name: "Changes" })).toBeVisible();
  await expect(page.getByRole("button", { name: "New change", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import CSV", exact: true })).toHaveCount(0);

  // 4. Tester and Administrator-only operator are denied without reading /api/changes.
  for (const deniedRole of [tester, administratorOnly]) {
    await page.unrouteAll();
    await mockSession(page, deniedRole);
    const { listRequests } = await mockChangeRoutes(page, deniedRole);
    await page.goto("/changes");
    await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
    expect(listRequests).toEqual([]);
  }
});

test("preserves unapproved-implementation warning on closed changes and labels standard vs imported approvals accurately", async ({ page }) => {
  const closedUnapproved: ChangeRecord = {
    ...unapprovedNormalChange,
    id: "201",
    title: "Closed unapproved firewall edit",
    state: "closed",
    implementedWithoutApproval: true,
    closedAt: "2026-12-04T15:00:00Z",
    closedBy: priya,
    closureNote: "Reviewed during post-incident audit.",
  };
  const approvedStandard: ChangeRecord = {
    ...secondPageChange,
    id: "202",
    title: "Standard DNS CAA update",
    changeType: "standard",
    state: "approved",
    approvedAt: null,
    approvedBy: null,
    implementedWithoutApproval: false,
  };
  const importedApprovedNormal: ChangeRecord = {
    ...awaitingApprovalOtherRequester,
    id: "203",
    title: "Imported approved IAM role change",
    changeType: "normal",
    state: "approved",
    source: "csv_import",
    sourceName: "Jira",
    approvedAt: "2026-12-04T08:00:00Z",
    approvedBy: null,
    implementedWithoutApproval: false,
  };

  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: () => ({
      changes: [closedUnapproved, approvedStandard, importedApprovedNormal],
      total: 3,
      nextAfter: null,
    }),
    details: {
      "201": { change: closedUnapproved },
      "202": { change: approvedStandard },
      "203": { change: importedApprovedNormal },
    },
  });

  // 1. Closed record with implementedWithoutApproval: true keeps warning across Register, Peek, and Record Page.
  await page.goto("/changes");
  const closedRow = page.getByRole("row").filter({ hasText: closedUnapproved.title });
  await expect(closedRow.getByText("Closed", { exact: true })).toBeVisible();
  await expect(closedRow.locator('[data-status-form="attention"]')).toContainText("without approval");

  await closedRow.getByRole("link", { name: closedUnapproved.title }).click();
  const peek = page.getByRole("dialog", { name: closedUnapproved.title });
  await expect(peek.getByText("Closed", { exact: true })).toBeVisible();
  await expect(peek.getByText("Implemented without approval", { exact: true })).toBeVisible();

  await page.goto("/changes/201");
  await expect(page.getByRole("heading", { level: 1, name: closedUnapproved.title })).toBeVisible();
  await expect(page.getByText("Closed", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Implemented without approval", { exact: true }).first()).toBeVisible();

  // 2. Approved Standard change without approvedAt/approvedBy shows pre-approved standard change (not "Not approved yet").
  await page.goto("/changes/202");
  await expect(page.getByRole("heading", { level: 1, name: approvedStandard.title })).toBeVisible();
  await expect(page.getByText("Pre-approved standard change", { exact: true })).toBeVisible();
  await expect(page.getByText("Not approved yet", { exact: true })).toHaveCount(0);

  // 3. CSV-imported approved Normal change without approvedBy shows imported approval (never "Pre-approved standard change").
  await page.goto("/changes/203");
  await expect(page.getByRole("heading", { level: 1, name: importedApprovedNormal.title })).toBeVisible();
  await expect(page.getByText("Imported approval", { exact: true })).toBeVisible();
  await expect(page.locator('time[datetime="2026-12-04T08:00:00Z"]')).toBeVisible();
  await expect(page.getByText("Pre-approved standard change", { exact: true })).toHaveCount(0);
});

test("waits on navigation verification without duplicate headers", async ({ page }) => {
  const sessionGate: { release: (() => void) | null } = { release: null };
  let sessionCount = 0;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [], total: 0, nextAfter: null },
  }));
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, members: [], nextAfter: null },
  }));
  await page.route("**/api/session", async (route) => {
    sessionCount += 1;
    if (sessionCount === 3) {
      await new Promise<void>((resolve) => {
        sessionGate.release = resolve;
      });
    }
    await route.fulfill({ json: operator });
  });

  const { detailRequests } = await mockChangeRoutes(page, operator, {
    pages: () => ({ changes: [unapprovedNormalChange], total: 1, nextAfter: null }),
    details: {
      "101": { change: unapprovedNormalChange, evidenceDocuments: [linkedEvidence], history: changeHistory },
    },
  });

  // Load full record first, move to another protected view, then go Back while session verification is held.
  await page.goto("/changes/101");
  await expect(page.getByRole("heading", { level: 1, name: unapprovedNormalChange.title })).toBeVisible();
  const detailCallsBeforeNav = detailRequests.length;

  await page.getByRole("navigation", { name: "Workspace navigation", exact: true })
    .getByRole("link", { name: "Controls", exact: true })
    .click();
  await expect(page.getByRole("heading", { level: 1, name: "Controls" })).toBeVisible();

  await page.goBack();
  // While session verification is in flight, WorkspacePending renders with a single PageHeader and no premature detail fetch.
  await expect(page.getByRole("status").filter({ hasText: "Loading changes" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  expect(detailRequests.length).toBe(detailCallsBeforeNav);

  // Release session verification; full record renders cleanly with one PageHeader.
  sessionGate.release?.();
  await expect(page.getByRole("heading", { level: 1, name: unapprovedNormalChange.title })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
});

test("retries transient 503 detail responses once automatically while 404 fails without retry", async ({ page }) => {
  await mockSession(page, operator);
  let transientAttempts = 0;
  let notFoundAttempts = 0;
  await mockChangeRoutes(page, operator, {
    details: (id) => {
      if (id === "101") {
        transientAttempts += 1;
        if (transientAttempts === 1) {
          return { change: unapprovedNormalChange, status: 503 };
        }
        return { change: unapprovedNormalChange, evidenceDocuments: [linkedEvidence], history: changeHistory };
      }
      if (id === "999") {
        notFoundAttempts += 1;
      }
      return undefined;
    },
  });

  await page.goto("/changes/101");
  await expect(page.getByRole("heading", { level: 1, name: unapprovedNormalChange.title })).toBeVisible();
  expect(transientAttempts).toBe(2);

  await page.goto("/changes/999");
  await expect(page.getByRole("heading", { level: 2, name: "Change record not found" })).toBeVisible();
  expect(notFoundAttempts).toBe(1);
});

test("shows only the refresh warning banner when a self-authored awaiting-approval change fails to refresh, and keeps Return to draft in More actions", async ({ page }) => {
  const selfAuthoredAwaiting: ChangeRecord = {
    ...awaitingApprovalOtherRequester,
    id: "105",
    title: "Update production VPC peering route",
    requesterMemberId: priya.id,
    requester: priya,
  };
  await mockSession(page, operator);
  let attempts = 0;
  await mockChangeRoutes(page, operator, {
    details: (id) => {
      if (id !== "105") return undefined;
      attempts += 1;
      if (attempts === 2) {
        return { change: selfAuthoredAwaiting, status: 500 };
      }
      return { change: selfAuthoredAwaiting, evidenceDocuments: [], history: [] };
    },
  });

  await page.goto("/changes/105");
  await expect(page.getByRole("heading", { level: 1, name: selfAuthoredAwaiting.title })).toBeVisible();

  const refreshNotice = page.getByRole("status").filter({
    has: page.getByRole("button", { name: "Retry", exact: true }),
  });
  const moreActions = page.getByRole("button", { name: `More actions for ${selfAuthoredAwaiting.title}` });

  // Initial load shows no banner and Return to draft lives in More actions.
  await expect(refreshNotice).toHaveCount(0);
  await moreActions.click();
  await expect(page.getByRole("menuitem", { name: "Return to draft", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  // Trigger a background detail refresh that fails: only the refresh banner renders and Return to draft stays reachable.
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect(refreshNotice).toBeVisible();
  await moreActions.click();
  await expect(page.getByRole("menuitem", { name: "Return to draft", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  // Retrying succeeds: the refresh warning clears and Return to draft is still in More actions.
  await refreshNotice.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(refreshNotice).toHaveCount(0);
  await moreActions.click();
  await expect(page.getByRole("menuitem", { name: "Return to draft", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  expect(attempts).toBe(3);
});

function detailFactValue(region: Locator, label: string) {
  return region.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
}

test("renders Not recorded for empty or whitespace-only change notes on the Overview tab", async ({ page }) => {
  const emptyNotesChange: ChangeRecord = {
    ...awaitingApprovalOtherRequester,
    id: "301",
    title: "Add webhook egress route without optional notes",
    state: "draft",
    riskImpactNote: "",
    testingNote: "",
    rollbackPlan: "",
  };
  const whitespaceNotesChange: ChangeRecord = {
    ...emptyNotesChange,
    id: "302",
    title: "Draft with whitespace-only notes",
    riskImpactNote: "   ",
    testingNote: "\n\t",
    rollbackPlan: " ",
  };

  // Transport decoding normalizes empty and whitespace-only API note strings to null while preserving recorded notes.
  const decodedEmpty = decodeChangeRecord(emptyNotesChange);
  expect(decodedEmpty.riskImpactNote).toBeNull();
  expect(decodedEmpty.testingNote).toBeNull();
  expect(decodedEmpty.rollbackPlan).toBeNull();

  const decodedWhitespace = decodeChangeRecord(whitespaceNotesChange);
  expect(decodedWhitespace.riskImpactNote).toBeNull();
  expect(decodedWhitespace.testingNote).toBeNull();
  expect(decodedWhitespace.rollbackPlan).toBeNull();

  const decodedPopulated = decodeChangeRecord(unapprovedNormalChange);
  expect(decodedPopulated.riskImpactNote).toBe(unapprovedNormalChange.riskImpactNote);
  expect(decodedPopulated.testingNote).toBe(unapprovedNormalChange.testingNote);
  expect(decodedPopulated.rollbackPlan).toBe(unapprovedNormalChange.rollbackPlan);

  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    details: {
      "301": { change: emptyNotesChange },
      "302": { change: whitespaceNotesChange },
      "101": { change: unapprovedNormalChange, evidenceDocuments: [linkedEvidence], history: changeHistory },
    },
  });

  // 1. API empty strings ("") render "Not recorded" for all three notes on Overview, each under its own heading.
  const note = (title: string) => page.getByRole("region", { name: title, exact: true });
  await page.goto("/changes/301");
  await expect(page.getByRole("heading", { level: 1, name: emptyNotesChange.title })).toBeVisible();
  await expect(note("Risk and impact")).toContainText("Not recorded");
  await expect(note("Testing")).toContainText("Not recorded");
  await expect(note("Rollback plan")).toContainText("Not recorded");

  // 2. Whitespace-only strings also render "Not recorded" rather than blank values.
  await page.goto("/changes/302");
  await expect(page.getByRole("heading", { level: 1, name: whitespaceNotesChange.title })).toBeVisible();
  await expect(note("Risk and impact")).toContainText("Not recorded");
  await expect(note("Testing")).toContainText("Not recorded");
  await expect(note("Rollback plan")).toContainText("Not recorded");

  // 3. Recorded notes continue to render their text verbatim.
  await page.goto("/changes/101");
  await expect(page.getByRole("heading", { level: 1, name: unapprovedNormalChange.title })).toBeVisible();
  await expect(note("Risk and impact")).toContainText(unapprovedNormalChange.riskImpactNote!);
  await expect(note("Testing")).toContainText(unapprovedNormalChange.testingNote!);
  await expect(note("Rollback plan")).toContainText(unapprovedNormalChange.rollbackPlan!);
  await expect(note("Risk and impact")).not.toContainText("Not recorded");
});

test("reads an older history page answered for another member only once, and opens the record again on page 1", async ({ page }) => {
  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    details: () => ({ change: unapprovedNormalChange, history: changeHistory, nextHistoryBefore: "30" }),
  });
  const reads: Array<string | null> = [];
  await page.route(/\/api\/changes\/101(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before);
    return before ? route.fulfill({ json: {
      access: { ...operator, memberId: "someone-else" }, change: unapprovedNormalChange,
      evidenceDocuments: [], history: changeHistory, nextHistoryBefore: null,
    } }) : route.fallback();
  });

  await page.goto("/changes/101?tab=history");
  const pagination = page.getByRole("navigation", { name: "Change history pages" });
  await pagination.getByRole("button", { name: /next/i }).click();
  await expect.poll(() => reads.lastIndexOf(null)).toBeGreaterThan(0);
  await expect(pagination).toBeVisible();
  await settleReads(page);
  expect(reads).toEqual([null, "30", null]);
});

test("register hides unconfigured emergency window for read-only roles and omits floating configure button", async ({ page }) => {
  const emergencyRow: ChangeRecord = {
    ...unapprovedNormalChange,
    id: "305",
    title: "Emergency bastion rule isolation",
    changeType: "emergency",
    state: "implemented",
    implementedWithoutApproval: false,
    approvedAt: null,
    approvedBy: null,
    emergencyApprovalWindowHours: null,
    emergencyApprovalDueAt: null,
    emergencyApprovalStatus: "pending",
  };

  // 1. Read-only Reviewer never sees unconfigured window notice on a populated register with emergency rows.
  await mockSession(page, reviewer);
  await mockChangeRoutes(page, reviewer, {
    pages: () => ({ changes: [emergencyRow], total: 1, nextAfter: null }),
    settings: defaultSettings,
  });
  await page.goto("/changes");
  await expect(page.getByRole("link", { name: emergencyRow.title })).toBeVisible();
  await expect(page.getByText(/Emergency approval window: Not set/i)).toHaveCount(0);

  // 2. Participant also does not see unconfigured window notice.
  await page.unrouteAll();
  await mockSession(page, participant);
  await mockChangeRoutes(page, participant, {
    pages: () => ({ changes: [emergencyRow], total: 1, nextAfter: null }),
    settings: defaultSettings,
  });
  await page.goto("/changes");
  await expect(page.getByRole("link", { name: emergencyRow.title })).toBeVisible();
  await expect(page.getByText(/Emergency approval window: Not set/i)).toHaveCount(0);

  // 3. Read-only Reviewer DOES see a configured window value when set.
  await page.unrouteAll();
  await mockSession(page, reviewer);
  await mockChangeRoutes(page, reviewer, {
    pages: () => ({ changes: [emergencyRow], total: 1, nextAfter: null }),
    settings: { emergencyApprovalWindowHours: 24, updatedAt: "2026-12-05T09:00:00Z", updatedBy: priya },
  });
  await page.goto("/changes");
  await expect(page.getByRole("link", { name: emergencyRow.title })).toBeVisible();
  await expect(page.getByText("Emergency approval window: 24 hours", { exact: true })).toBeVisible();

  // 4. Operator reads the unconfigured window on its menu item, with no floating Configure window button.
  await page.unrouteAll();
  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: () => ({ changes: [emergencyRow], total: 1, nextAfter: null }),
    settings: defaultSettings,
  });
  await page.goto("/changes");
  await expect(page.getByRole("link", { name: emergencyRow.title })).toBeVisible();
  await page.getByRole("button", { name: "More change register actions" }).click();
  await expect(page.getByRole("menuitem", { name: /Emergency approval window.*Not set/ })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Configure window", exact: true })).toHaveCount(0);
});

test("a register row shows the date the register sorts by, and an emergency change awaiting review keeps its review's due time beside its status", async ({ page }) => {
  const pendingWithDue: ChangeRecord = {
    ...unapprovedNormalChange,
    id: "305",
    title: "Emergency bastion rule isolation",
    changeType: "emergency",
    state: "implemented",
    implementedWithoutApproval: false,
    approvedAt: null,
    approvedBy: null,
    emergencyApprovalWindowHours: 24,
    emergencyApprovalDueAt: "2026-12-13T10:00:00Z",
    emergencyApprovalStatus: "pending",
  };
  const overdueWithDue: ChangeRecord = {
    ...pendingWithDue,
    id: "306",
    title: "Emergency KMS policy revoke",
    emergencyApprovalDueAt: "2026-12-10T10:00:00Z",
    emergencyApprovalStatus: "overdue",
  };
  const pendingWithoutDue: ChangeRecord = {
    ...pendingWithDue,
    id: "307",
    title: "Emergency VPN gateway swap",
    emergencyApprovalWindowHours: null,
    emergencyApprovalDueAt: null,
  };
  const plannedOnly: ChangeRecord = { ...awaitingApprovalOtherRequester, id: "308", title: "Planned DNS cutover" };
  const recordedOnly: ChangeRecord = {
    ...awaitingApprovalOtherRequester,
    id: "309",
    title: "Unscheduled NTP review",
    state: "draft",
    plannedAt: null,
    actualAt: null,
  };
  const all = [pendingWithDue, overdueWithDue, pendingWithoutDue, plannedOnly, recordedOnly];

  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: () => ({ changes: all, total: all.length, nextAfter: null }),
    settings: { emergencyApprovalWindowHours: 24, updatedAt: "2026-12-05T09:00:00Z", updatedBy: priya },
  });
  await page.goto("/changes");
  const table = page.getByRole("table", { name: "Change records" });
  await expect(table).toBeVisible();
  const rowOf = (record: ChangeRecord) => table.getByRole("row", { name: new RegExp(record.title) });

  // The row's last date is the one "Latest date" and "Earliest date" order by: when the change ran, else when it is
  // planned, else when it was recorded, for an emergency change awaiting review as for any other.
  for (const [record, label, value] of [
    [pendingWithDue, "Actual", pendingWithDue.actualAt],
    [overdueWithDue, "Actual", overdueWithDue.actualAt],
    [pendingWithoutDue, "Actual", pendingWithoutDue.actualAt],
    [plannedOnly, "Planned", plannedOnly.plannedAt],
    [recordedOnly, "Recorded", recordedOnly.createdAt],
  ] as const) {
    const row = rowOf(record);
    await expect(row.locator("time").last()).toHaveAttribute("datetime", value!);
    await expect(row).toContainText(new RegExp(`${label} \\d{1,2} \\w{3} 2026`));
  }

  // The review's due time stays on the row, beside the one status mark, so no date is dropped.
  const pendingRow = rowOf(pendingWithDue);
  await expect(pendingRow.locator("[data-status-form]")).toHaveCount(1);
  await expect(pendingRow).toContainText("Waiting for review");
  await expect(pendingRow).toContainText(/due 13 Dec 2026, 10:00 UTC/);
  await expect(pendingRow.locator('time[datetime="2026-12-13T10:00:00Z"]')).toHaveCount(1);

  const overdueRow = rowOf(overdueWithDue);
  await expect(overdueRow.locator("[data-status-form]")).toHaveCount(1);
  await expect(overdueRow).toContainText("Follow-up approval overdue");
  await expect(overdueRow).toContainText(/was due 10 Dec 2026, 10:00 UTC/);

  await expect(rowOf(pendingWithoutDue)).toContainText("no due time");
});

test("overdue emergency implementation renders a single overdue status mark", async ({ page }) => {
  const overdueEmergency: ChangeRecord = {
    ...unapprovedNormalChange,
    id: "310",
    title: "Emergency WAF rule bypass audit",
    changeType: "emergency",
    state: "implemented",
    implementedWithoutApproval: false,
    approvedAt: null,
    approvedBy: null,
    emergencyApprovalWindowHours: 24,
    emergencyApprovalDueAt: "2026-12-10T10:00:00Z",
    emergencyApprovalStatus: "overdue",
    evidenceDocumentCount: 1,
  };

  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    details: {
      "310": {
        change: overdueEmergency,
        evidenceDocuments: [linkedEvidence],
        history: changeHistory,
      },
    },
  });

  await page.goto("/changes/310?tab=implementation");
  const implRegion = page.getByRole("region", { name: "Implementation record" });
  const approvalFact = detailFactValue(implRegion, "Approval");
  await expect(approvalFact.locator("[data-status-form]")).toHaveCount(1);
  await expect(approvalFact.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(approvalFact).toContainText("Follow-up approval overdue");
  await expect(approvalFact).toContainText(/Due 10 Dec 2026/i);
});

test("linked document peek opened inside a change record preserves the change browser tab title", async ({ page }) => {
  const changeWithEvidence: ChangeRecord = {
    ...unapprovedNormalChange,
    id: "311",
    title: "Renew edge CDN wildcard TLS certificate",
    implementedBy: null,
    evidenceDocumentCount: 1,
  };

  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    details: {
      "311": {
        change: changeWithEvidence,
        evidenceDocuments: [linkedEvidence],
        history: changeHistory,
      },
    },
  });
  await page.route(/\/api\/documents\/501\/versions\/\d+\/redactions(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, redactions: [], nextBefore: null },
  }));
  await page.route(/\/api\/documents\/501(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      document: {
        id: "501",
        title: linkedEvidence.title,
        classification: "internal",
        ownerMemberId: priya.id,
        owner: priya,
        createdByMemberId: priya.id,
        createdBy: priya,
        createdAt: "2026-12-03T10:00:00Z",
        versionCount: 2,
        currentVersion: {
          version: 2,
          digest: linkedEvidence.digest,
          sizeBytes: 4096,
          contentType: "application/pdf",
          fileName: linkedEvidence.fileName,
          uploadedByMemberId: priya.id,
          uploadedBy: priya,
          uploadedAt: "2026-12-03T10:20:00Z",
        },
      },
      limits: { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf", "image/png", "text/csv"] },
      versions: [
        {
          version: 2,
          digest: linkedEvidence.digest,
          sizeBytes: 4096,
          contentType: "application/pdf",
          fileName: linkedEvidence.fileName,
          uploadedByMemberId: priya.id,
          uploadedBy: priya,
          uploadedAt: "2026-12-03T10:20:00Z",
        },
      ],
      nextBefore: null,
    },
  }));

  await page.goto("/changes/311?tab=implementation");
  const expectedTitle = `${changeWithEvidence.title} · Changes · Open Compliance`;
  await expect(page).toHaveTitle(expectedTitle);
  const unknownImplementer = page.locator(".oc-person", { hasText: "Unknown member" });
  await expect(unknownImplementer).toBeVisible();
  await expect(unknownImplementer.locator(".oc-status-badge, svg")).toHaveCount(0);

  await page.getByRole("link", { name: linkedEvidence.title }).click();
  const docPeek = page.getByRole("dialog", { name: linkedEvidence.title });
  await expect(docPeek).toBeVisible();
  await expect(docPeek.getByText(linkedEvidence.fileName!)).toBeVisible();
  await expect(page).toHaveTitle(expectedTitle);

  await page.keyboard.press("Escape");
  await expect(docPeek).toBeHidden();
  await expect(page).toHaveTitle(expectedTitle);
});

test("a linked document that no longer exists opens as not found, not as a denied warning", async ({ page }) => {
  const changeWithEvidence: ChangeRecord = {
    ...unapprovedNormalChange,
    id: "311",
    title: "Renew edge CDN wildcard TLS certificate",
    implementedBy: null,
    evidenceDocumentCount: 1,
  };

  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    details: {
      "311": {
        change: changeWithEvidence,
        evidenceDocuments: [linkedEvidence],
        history: changeHistory,
      },
    },
  });
  await page.route(/\/api\/documents\/501(?:\?|$)/, (route) => route.fulfill({
    status: 404,
    json: { error: "not_found" },
  }));

  await page.goto("/changes/311?tab=implementation");
  await page.getByRole("link", { name: linkedEvidence.title }).click();

  const docPeek = page.getByRole("dialog", { name: "Document" });
  await expect(docPeek.getByRole("heading", { level: 3, name: "Document not found" })).toBeVisible();
  await expect(docPeek.getByRole("alert")).toHaveCount(0);
  await expect(docPeek.getByRole("button", { name: "Retry" })).toHaveCount(0);
});

test("orders changes on the server from the sort menu, keeps the order in the address, and pages a sorted list by page number", async ({ page }) => {
  await mockSession(page, operator);
  const { listRequests } = await mockChangeRoutes(page, operator, {
    pages: (params) => {
      if (params.get("sort") === "title_asc") {
        return params.get("page") === "2"
          ? { changes: [secondPageChange], total: 3, nextAfter: null, hasMore: false }
          : { changes: [unapprovedNormalChange, awaitingApprovalOtherRequester], total: 3, nextAfter: null, hasMore: true };
      }
      return { changes: [awaitingApprovalOtherRequester, unapprovedNormalChange], total: 3, nextAfter: "101" };
    },
  });
  const firstRow = page.locator("tbody tr").first();

  await page.goto("/changes");
  await expect(firstRow).toContainText(awaitingApprovalOtherRequester.title);
  expect(listRequests.at(-1)?.get("sort")).toBe("needs_action");

  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Title (A–Z)", exact: true }).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("sort") === "title_asc" && !url.searchParams.has("page"));
  expect(listRequests.at(-1)?.get("sort")).toBe("title_asc");
  expect(listRequests.at(-1)?.get("after")).toBeNull();
  // The rows keep the server's order, not newest first.
  await expect(firstRow).toContainText(unapprovedNormalChange.title);

  const pagination = page.getByRole("navigation", { name: "Change register pages" });
  await pagination.getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("sort") === "title_asc"
    && url.searchParams.get("page") === "2"
    && !url.searchParams.has("after"));
  await expect(page.getByRole("link", { name: secondPageChange.title })).toBeVisible();
  expect(listRequests.at(-1)?.get("page")).toBe("2");
  expect(listRequests.at(-1)?.get("after")).toBeNull();

  // The order survives a reload. Newest first is a picked order too: it stays in the address and survives a reload.
  await page.reload();
  await expect(page.getByRole("link", { name: secondPageChange.title })).toBeVisible();
  expect(listRequests.at(-1)?.get("sort")).toBe("title_asc");
  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Newest first", exact: true }).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("sort") === "newest" && !url.searchParams.has("page"));
  await expect(firstRow).toContainText(awaitingApprovalOtherRequester.title);
  expect(listRequests.at(-1)?.get("sort")).toBeNull();
  expect(listRequests.at(-1)?.get("page")).toBeNull();
  await page.reload();
  await expect(page.getByRole("button", { name: "Sort: Newest first" })).toBeVisible();

  // The order that puts changes needing action first is the one an address without an order means.
  await page.getByRole("button", { name: /^Sort: / }).click();
  await page.getByRole("menuitemradio", { name: "Needs action first", exact: true }).click();
  await expect(page).toHaveURL("/changes");
  expect(listRequests.at(-1)?.get("sort")).toBe("needs_action");
});

test("a cached first page of a sorted list keeps its Next link when the page is read again after a visit to the second", async ({ page }) => {
  await mockSession(page, operator);
  let firstPageReads = 0;
  const { listRequests } = await mockChangeRoutes(page, operator, {
    pages: (params) => {
      if (params.get("page") === "2") {
        return { changes: [secondPageChange], total: 3, nextAfter: null, hasMore: false };
      }
      firstPageReads += 1;
      // The read that follows Back fails, so the page on screen is the one the cache holds.
      if (firstPageReads > 1) return { changes: [], total: 0, nextAfter: null, status: 500 };
      return { changes: [unapprovedNormalChange, awaitingApprovalOtherRequester], total: 3, nextAfter: null, hasMore: true };
    },
  });
  const pagination = page.getByRole("navigation", { name: "Change register pages" });

  await page.goto("/changes?sort=title_asc");
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  await pagination.getByRole("link", { name: /next/i }).click();
  await expect(page.getByRole("link", { name: secondPageChange.title })).toBeVisible();
  await expect(pagination.getByRole("link", { name: /next/i })).toHaveCount(0);

  await pagination.getByRole("link", { name: /previous/i }).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("sort") === "title_asc" && !url.searchParams.has("page"));
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  await expect.poll(() => firstPageReads).toBe(2);
  expect(listRequests.at(-1)?.get("page")).toBeNull();
  await expect(pagination.getByRole("link", { name: /next/i })).toBeVisible();
});

test("a sorted page past the end of the list says there is nothing on it and links to the first page", async ({ page }) => {
  await mockSession(page, operator);
  const { listRequests } = await mockChangeRoutes(page, operator, {
    pages: (params) => params.get("page") === "9"
      ? { changes: [], total: 3, nextAfter: null, hasMore: false }
      : { changes: [unapprovedNormalChange, awaitingApprovalOtherRequester], total: 3, nextAfter: null, hasMore: true },
  });

  await page.goto("/changes?sort=title_asc&page=9");
  await expect(page.getByRole("heading", { name: "No changes on this page", exact: true })).toBeVisible();
  await expect(page.getByText("No changes recorded yet")).toHaveCount(0);
  expect(listRequests.at(-1)?.get("page")).toBe("9");

  await page.getByRole("link", { name: "Go to the first page", exact: true }).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("sort") === "title_asc" && !url.searchParams.has("page"));
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  expect(listRequests.at(-1)?.get("page")).toBeNull();
});
