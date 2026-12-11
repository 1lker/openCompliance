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
    settings?: ChangeSettings;
    details?: Record<
      string,
      {
        change: ChangeRecord;
        evidenceDocuments?: ChangeEvidenceDocument[];
        history?: ChangeHistoryEvent[];
        nextHistoryBefore?: string | null;
        status?: number;
      }
    >;
  } = {},
) {
  const listRequests: URLSearchParams[] = [];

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
    const detail = options.details?.[id];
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

  return { listRequests };
}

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
