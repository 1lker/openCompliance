import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  ChangeEvidenceDocument,
  ChangeHistoryEvent,
  ChangeRecord,
  ChangeSettings,
} from "../src/change-records/types";
import { person } from "./support/people";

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
  emergencyApprovalWindowHours: 48,
  isDefault: true,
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
      status?: number;
    };
    details?: Record<string, { change: ChangeRecord; evidenceDocuments?: ChangeEvidenceDocument[]; history?: ChangeHistoryEvent[] }>;
  } = {},
) {
  const listRequests: URLSearchParams[] = [];
  const detailRequests: string[] = [];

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
        settings: defaultSettings,
      },
    });
  });

  await page.route(/\/api\/changes\/([^/?]+)(?:\?|$)/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const match = /\/api\/changes\/([^/?]+)/.exec(new URL(route.request().url()).pathname);
    const id = match?.[1] ?? "";
    if (id === "systems" || id === "settings") return route.fallback();
    detailRequests.push(id);
    const detail = options.details?.[id];
    if (!detail) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({
      json: {
        access,
        change: detail.change,
        evidenceDocuments: detail.evidenceDocuments ?? [],
        history: detail.history ?? [],
        nextHistoryBefore: null,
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
      const q = (params.get("q") ?? "").toLowerCase();
      const all = [unapprovedNormalChange, awaitingApprovalOtherRequester];
      const filtered = all.filter((item) =>
        (!state || item.state === state)
        && (!q || item.title.toLowerCase().includes(q)),
      );
      return { changes: filtered, total: filtered.length, nextAfter: null };
    },
  });

  await page.goto("/changes");
  await expect(page.getByRole("heading", { level: 1, name: "Changes" })).toBeVisible();
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();

  await page.getByLabel("Search changes").fill("firewall");
  await page.getByLabel("Period from (UTC)").fill("2026-12-01");
  await page.getByLabel("Period to (UTC)").fill("2026-12-31");

  await page.getByRole("combobox", { name: "State" }).click();
  await page.getByRole("option", { name: "Implemented without approval" }).click();

  await page.getByRole("combobox", { name: "Type" }).click();
  await page.getByRole("option", { name: "Normal" }).click();

  await page.getByRole("combobox", { name: "Category" }).click();
  await page.getByRole("option", { name: "Cloud console & IAM" }).click();

  await expect(page).toHaveURL((url) =>
    url.pathname === "/changes"
    && url.searchParams.get("q") === "firewall"
    && url.searchParams.get("from") === "2026-12-01"
    && url.searchParams.get("to") === "2026-12-31"
    && url.searchParams.get("state") === "implemented_without_approval"
    && url.searchParams.get("type") === "normal"
    && url.searchParams.get("category") === "cloud-console-and-iam",
  );
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  await expect(page.getByRole("link", { name: awaitingApprovalOtherRequester.title })).toHaveCount(0);

  await page.reload();
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  await expect(page.getByRole("link", { name: awaitingApprovalOtherRequester.title })).toHaveCount(0);
  const lastQuery = listRequests.at(-1)!;
  expect(lastQuery.get("from")).toBe("2026-12-01");
  expect(lastQuery.get("to")).toBe("2026-12-31");
  expect(lastQuery.get("state")).toBe("implemented_without_approval");
  expect(lastQuery.get("changeType")).toBe("normal");
  expect(lastQuery.get("category")).toBe("cloud-console-and-iam");
  expect(lastQuery.get("q")).toBe("firewall");

  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL("/changes");
  await expect(page.getByRole("link", { name: awaitingApprovalOtherRequester.title })).toBeVisible();
});

test("pages forward and backward through cursor pagination with href links", async ({ page }) => {
  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: (params) => {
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

  await page.goto("/changes");
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
  const pagination = page.getByRole("navigation", { name: "Change register pages" });
  const nextControl = pagination.getByRole("link", { name: /next/i }).or(pagination.getByRole("button", { name: /next/i })).first();
  await expect(nextControl).toBeVisible();
  await nextControl.click();

  await expect(page).toHaveURL((url) => url.searchParams.get("after") === "102" && url.searchParams.get("page") === "2");
  await expect(page.getByRole("link", { name: secondPageChange.title })).toBeVisible();

  const prevControl = pagination.getByRole("link", { name: /previous/i }).or(pagination.getByRole("button", { name: /previous/i })).first();
  await prevControl.click();
  await expect(page).toHaveURL("/changes");
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();
});

test("keeps loaded rows visible under a warning banner on refresh failure and recovers on Retry", async ({ page }) => {
  await mockSession(page, operator);
  let failPageTwo = true;
  await mockChangeRoutes(page, operator, {
    pages: (params) => {
      if (params.get("state") === "awaiting_approval") {
        if (failPageTwo) return { changes: [], total: 0, nextAfter: null, status: 500 };
        return { changes: [awaitingApprovalOtherRequester], total: 1, nextAfter: null };
      }
      return {
        changes: [unapprovedNormalChange, awaitingApprovalOtherRequester],
        total: 2,
        nextAfter: null,
      };
    },
  });

  await page.goto("/changes");
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();

  await page.getByRole("combobox", { name: "State" }).click();
  await page.getByRole("option", { name: "Awaiting approval" }).click();

  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  // Loaded rows stay visible while the refresh failure banner offers Retry.
  await expect(page.getByRole("link", { name: unapprovedNormalChange.title })).toBeVisible();

  failPageTwo = false;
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

  await peek.getByRole("button", { name: "Next change", exact: true }).click();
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

test("links row titles directly to the full record page below 640 px and to the peek at desktop width", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await mockChangeRoutes(page, operator, {
    pages: () => ({ changes: [unapprovedNormalChange], total: 1, nextAfter: null }),
    details: { "101": { change: unapprovedNormalChange, evidenceDocuments: [linkedEvidence], history: changeHistory } },
  });

  await page.goto("/changes");
  const titleLink = page.getByRole("link", { name: unapprovedNormalChange.title });
  const isNarrow = (page.viewportSize()?.width ?? 1440) < 640;
  await expect(titleLink).toHaveAttribute("href", isNarrow ? "/changes/101" : "/changes?peek=change%3A101");
});

test("renders full record page with preserved breadcrumb, URL-backed tabs, and invalid-ID protection", async ({ page }) => {
  await mockSession(page, operator);
  const { detailRequests } = await mockChangeRoutes(page, operator, {
    details: {
      "101": { change: unapprovedNormalChange, evidenceDocuments: [linkedEvidence], history: changeHistory },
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

  await page.getByRole("tab", { name: /History/ }).click();
  await expect(page).toHaveURL((url) => url.pathname === "/changes/101" && url.searchParams.get("tab") === "history");
  await expect(page.getByRole("region", { name: "Audit timeline" })).toBeVisible();

  // Malformed ID renders not-found state without sending an API request.
  const callsBefore = detailRequests.length;
  await page.goto("/changes/not-a-change");
  await expect(page.getByRole("heading", { level: 1, name: "Change record not found" })).toBeVisible();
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
