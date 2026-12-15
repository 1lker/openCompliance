import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { MANAGEMENT_REVIEW_INPUTS } from "../src/internal-audits/constants";
import type {
  InternalAudit,
  InternalAuditDetail,
  ManagementReview,
  ManagementReviewDetail,
  ManagementReviewInputItem,
  Nonconformity,
  NonconformityDetail,
} from "../src/internal-audits/types";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { expectSelectedTabPanel } from "./support/tabs";

const priya = person("priya-shah", "Priya Shah");
const lena = person("lena-fischer", "Lena Fischer");

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: priya.id,
  role: "operator",
};

const secondOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: lena.id,
  role: "operator",
};

async function mockBaseWorkspace(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/workspace/members*", (route) => {
    const prefix = (new URL(route.request().url()).searchParams.get("prefix") ?? "").toLowerCase();
    const list = [priya, lena].filter(
      (entry) => entry.id.startsWith(prefix) || entry.displayName.toLowerCase().startsWith(prefix),
    );
    return route.fulfill({ json: memberPage(access, list.map((entry) => [entry.id, entry.displayName] as const)) });
  });
  await page.route("**/api/governance/cadence", (route) =>
    route.fulfill({
      json: {
        access,
        cadence: {
          internalAudit: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
          managementReview: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
          effectivenessCheckDays: null,
          dueSoonDays: 30,
          asOf: "2026-12-12",
          updatedAt: null,
          updatedBy: null,
        },
      },
    }),
  );
  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({
      json: {
        access,
        packs: [
          {
            origin: "shipped",
            framework: "iso-iec-27001",
            edition: "2022",
            name: "ISO/IEC 27001",
            requirementCount: 93,
            mappedRequirementCount: 40,
            active: true,
            readiness: null,
          },
        ],
      },
    }),
  );
}

async function headerActionNames(page: Page): Promise<string[]> {
  const header = page.locator("header").first();
  return header.locator("button, a").evaluateAll((controls) => controls
    .filter((control) => !control.closest("nav") && !control.closest('[role="tablist"]') && control.checkVisibility({ visibilityProperty: true }))
    .map((control) => control.textContent?.trim() || (control.getAttribute("aria-label") ?? "")));
}

function makeNonconformity(overrides: Partial<Nonconformity> = {}): Nonconformity {
  return {
    id: "31",
    revision: 1,
    remediationTaskId: null,
    sourceKind: "internal_audit",
    title: "Quarterly access review missed deadline",
    description: "Quarterly production access review completed after its window.",
    correction: "Completed ad-hoc review of active production accounts.",
    rootCause: "Manual calendar reminders without escalation.",
    correctiveAction: "Enable recurring evidence requests and escalation reminders.",
    severity: "high",
    ownerMemberId: priya.id,
    owner: priya,
    discoveredOn: "2026-11-02",
    defaultDueOn: "2026-12-02",
    dueOn: "2026-12-02",
    dueReason: null,
    overdue: true,
    status: "open",
    controlId: null,
    controlTitle: null,
    internalAuditId: null,
    internalAuditFindingId: null,
    auditEngagementId: null,
    auditFeedbackId: null,
    checkId: null,
    managementReviewId: null,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-11-02T09:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-11-02T09:00:00Z",
    effectivenessReviewsCount: 0,
    ...overrides,
  };
}

function makeNonconformityDetail(nc: Nonconformity): NonconformityDetail {
  return {
    access: operator,
    nonconformity: nc,
    internalAuditSource: null,
    engagementSource: null,
    checkSource: null,
    managementReviewSource: null,
    effectivenessReviews: [],
    revisionCount: nc.revision,
  };
}

function makeReviewInputs(pendingKeys: readonly string[]): ManagementReviewInputItem[] {
  const pending = new Set(pendingKeys);
  return MANAGEMENT_REVIEW_INPUTS.map((canonical) =>
    pending.has(canonical.key)
      ? { key: canonical.key, status: "pending", summary: null, notApplicableReason: null }
      : { key: canonical.key, status: "addressed", summary: `Reviewed ${canonical.key}.`, notApplicableReason: null },
  );
}

function makeReview(pendingKeys: readonly string[], overrides: Partial<ManagementReview> = {}): ManagementReview {
  const inputs = makeReviewInputs(pendingKeys);
  const addressedCount = inputs.filter((item) => item.status === "addressed").length;
  const notApplicableCount = inputs.filter((item) => item.status === "not_applicable").length;
  const pendingCount = inputs.length - addressedCount - notApplicableCount;
  return {
    id: "21",
    revision: 1,
    title: "Q2 ISMS management review",
    reviewDate: "2026-12-07",
    status: "draft",
    overdue: true,
    attendees: [{ name: "Priya Shah", roleTitle: "Compliance manager" }],
    inputs,
    addressedCount,
    notApplicableCount,
    pendingCount,
    decisions: [],
    summary: null,
    completedByMemberId: null,
    completedBy: null,
    completedAt: null,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-12-01T10:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-12-01T10:00:00Z",
    actionsCount: 0,
    openActionsCount: 0,
    internalAuditIds: [],
    nonconformityIds: [],
    ...overrides,
  };
}

function makeReviewDetail(review: ManagementReview): ManagementReviewDetail {
  return {
    access: operator,
    review,
    actions: [],
    linkedAudits: [],
    linkedNonconformities: [],
    revisionCount: review.revision,
  };
}

function makeAudit(overrides: Partial<InternalAudit> = {}): InternalAudit {
  return {
    id: "11",
    revision: 1,
    title: "Annual change and access internal audit",
    scope: "Production infrastructure and identity providers.",
    criteria: "ISO/IEC 27001 Annex A access and change controls.",
    frameworkCodes: ["iso-iec-27001:2022"],
    plannedDate: "2026-11-21",
    status: "planned",
    overdue: false,
    auditorMemberId: null,
    auditor: null,
    auditorName: "Nadia Okafor",
    auditorAffiliation: "Assurance Advisory",
    independenceNote: "External auditor independent of engineering.",
    independenceConflictControlIds: [],
    independenceConflictReason: null,
    independenceAcknowledgedByMemberId: null,
    independenceAcknowledgedBy: null,
    independenceAcknowledgedAt: null,
    testingGuardrails: null,
    auditDate: null,
    areasCovered: null,
    evidenceReviewed: null,
    summary: null,
    completedByMemberId: null,
    completedBy: null,
    completedAt: null,
    createdByMemberId: priya.id,
    createdBy: priya,
    createdAt: "2026-11-01T09:00:00Z",
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-11-01T09:00:00Z",
    findingCount: 0,
    auditedControlIds: [],
    scopeEntryIds: [],
    ...overrides,
  };
}

function peekPanel(page: Page): Locator {
  return page.getByRole("dialog");
}

test("FilterBar MultiSelector shows the chosen option label for one selection and preserves multiple checked filters", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const openNc = makeNonconformity({ id: "31", title: "Open access gap", status: "open" });
  const doneNc = makeNonconformity({ id: "32", title: "Completed logging fix", status: "action_completed" });
  const closedNc = makeNonconformity({ id: "33", title: "Closed backup action", status: "closed", overdue: false });
  const allItems = [openNc, doneNc, closedNc];

  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    const items = status ? allItems.filter((item) => item.status === status) : allItems;
    return route.fulfill({ json: { access: operator, nonconformities: items, total: items.length, nextBefore: null } });
  });

  await page.goto("/internal-audits?section=corrective-actions");
  const table = page.getByRole("table", { name: "Corrective actions" });
  await expect(table.getByRole("row")).toHaveCount(4);

  const statusFilter = page.getByRole("combobox", { name: "Status" });
  await statusFilter.click();
  await page.getByRole("option", { name: "Open", exact: true }).click();
  await expect(statusFilter).toContainText("Open");
  await expect(statusFilter).not.toContainText("1 selected");
  await expect(table.getByText("Open access gap")).toBeVisible();
  await expect(table.getByText("Completed logging fix")).toHaveCount(0);

  // Checking a second option keeps both selections checked and displays both matching records.
  await page.getByRole("option", { name: "Action completed", exact: true }).click();
  await expect(statusFilter).toContainText("2 selected");
  await expect(page.getByRole("option", { name: "Open", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("option", { name: "Action completed", exact: true })).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Escape");

  await expect(table.getByText("Open access gap")).toBeVisible();
  await expect(table.getByText("Completed logging fix")).toBeVisible();
  await expect(table.getByText("Closed backup action")).toHaveCount(0);
  expect(new URL(page.url()).searchParams.getAll("status")).toEqual(["open", "action_completed"]);

  // Another FilterBar + MultiSelector caller (External findings) also displays the chosen option label on single selection.
  await page.route(/\/api\/external-findings(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        findings: [
          {
            id: "finding-101",
            workspaceId: operator.workspaceId,
            title: "TLS 1.1 accepted on edge listener",
            scope: "Public edge endpoints",
            createdByMemberId: priya.id,
            testerMemberId: lena.id,
            remediationOwnerMemberId: priya.id,
            createdAt: "2026-10-10T09:00:00Z",
            latestOutcome: "still_open",
          },
        ],
        nextAfter: null,
      },
    }));
  await page.goto("/audits/findings");
  const findingsStatus = page.getByRole("combobox", { name: "Status" });
  await findingsStatus.click();
  await page.getByRole("option", { name: "Still open", exact: true }).click();
  await expect(findingsStatus).toContainText("Still open");
  await expect(findingsStatus).not.toContainText("1 selected");
  await page.getByRole("option", { name: "Resolved", exact: true }).click();
  await expect(findingsStatus).toContainText("2 selected");
});

test("corrective action promotes Edit details for the owner and promotes Record effectiveness review only when an independent reviewer can close it", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  const ownedOpen = makeNonconformity({ id: "31", status: "open", ownerMemberId: priya.id, owner: priya });

  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, nonconformities: [ownedOpen], total: 1, nextBefore: null } }));
  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: { ...ownedOpen, ...makeNonconformityDetail(ownedOpen) } } }));

  // Owner viewing an open corrective action gets Edit details as the primary action on both peek and record.
  await page.goto("/internal-audits?section=corrective-actions&peek=nonconformity:31");
  const peek = peekPanel(page);
  await expect(peek.getByRole("button", { name: "Edit details" })).toBeVisible();
  await expect(peek.getByRole("button", { name: "Record effectiveness review" })).toHaveCount(0);

  await page.goto("/internal-audits?nonconformity=31");
  await expect.poll(() => headerActionNames(page)).toEqual(["Record effectiveness review", "Edit details"]);

  // Independent reviewer viewing an action_completed item with a plan gets Record effectiveness review as primary.
  const readyForReview = makeNonconformity({
    id: "31",
    status: "action_completed",
    ownerMemberId: priya.id,
    owner: priya,
    correctiveAction: "Automated quarterly reminders enabled.",
  });
  await page.unroute("**/api/session");
  await page.unroute("**/api/nonconformities/31");
  await page.unroute(/\/api\/nonconformities(?:\?|$)/);
  await page.route("**/api/session", (route) => route.fulfill({ json: secondOperator }));
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: secondOperator, nonconformities: [readyForReview], total: 1, nextBefore: null } }));
  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: secondOperator, nonconformity: { ...readyForReview, ...makeNonconformityDetail(readyForReview) } } }));

  await page.goto("/internal-audits?section=corrective-actions&peek=nonconformity:31");
  await expect(peekPanel(page).getByRole("button", { name: "Record effectiveness review" })).toBeVisible();

  await page.goto("/internal-audits?nonconformity=31");
  await expect.poll(() => headerActionNames(page)).toEqual(["Edit details", "Record effectiveness review"]);
});

test("draft management review leads with Edit draft, supports single-topic edits and adding decisions, and uses a compact create drawer", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  let review = makeReview(["supplier_security"]);
  const revisionPayloads: Record<string, unknown>[] = [];
  const createPayloads: Record<string, unknown>[] = [];

  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      createPayloads.push(body);
      const created = makeReview(MANAGEMENT_REVIEW_INPUTS.map((item) => item.key), {
        id: "22",
        title: String(body.title ?? "New review"),
      });
      return route.fulfill({ status: 201, json: { access: operator, review: { ...created, ...makeReviewDetail(created) } } });
    }
    return route.fulfill({ json: { access: operator, reviews: [review], total: 1, nextBefore: null } });
  });
  await page.route("**/api/management-reviews/21", (route) =>
    route.fulfill({ json: { access: operator, review: { ...review, ...makeReviewDetail(review) } } }));
  await page.route("**/api/management-reviews/21/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    revisionPayloads.push(body);
    const nextInputs = body.inputs as ManagementReviewInputItem[];
    const nextDecisions = body.decisions as ManagementReview["decisions"];
    const addressedCount = nextInputs.filter((item) => item.status === "addressed").length;
    const notApplicableCount = nextInputs.filter((item) => item.status === "not_applicable").length;
    review = {
      ...review,
      revision: review.revision + 1,
      inputs: nextInputs,
      addressedCount,
      notApplicableCount,
      pendingCount: nextInputs.length - addressedCount - notApplicableCount,
      decisions: nextDecisions,
    };
    return route.fulfill({ status: 201, json: { access: operator, review: { ...review, ...makeReviewDetail(review) } } });
  });

  // 1. Streamlined New management review drawer does not render the 8 topic selectors upfront.
  await page.goto("/internal-audits?section=reviews");
  await page.getByRole("button", { name: "New management review" }).click();
  const createDrawer = page.getByRole("dialog", { name: "New management review" });
  await expect(createDrawer.getByRole("combobox", { name: /^Status for / })).toHaveCount(0);
  await createDrawer.getByLabel("Review title").fill("Q3 leadership review");
  await createDrawer.getByRole("button", { name: "Create review" }).click();
  await expect(createDrawer).toHaveCount(0);
  expect(createPayloads).toHaveLength(1);
  expect((createPayloads[0]?.inputs as ManagementReviewInputItem[])).toHaveLength(MANAGEMENT_REVIEW_INPUTS.length);

  // 2. Incomplete draft leads with Edit draft (the primary, last in the row), and per-topic Edit updates just that topic.
  await page.goto("/internal-audits?review=21");
  await expect.poll(() => headerActionNames(page)).toEqual([
    "Mark complete",
    "More actions for Q2 ISMS management review",
    "Edit draft",
  ]);

  await page.getByRole("button", { name: /^Edit \d+\. Third-party and supplier security status$/ }).click();
  const topicDrawer = page.getByRole("dialog", { name: "Edit review topic" });
  await topicDrawer.getByRole("combobox", { name: "Topic status" }).click();
  await page.getByRole("option", { name: "Addressed" }).click();
  await topicDrawer.getByLabel("Summary").fill("Reviewed tier-1 supplier assessments with zero overdue items.");
  await topicDrawer.getByRole("button", { name: "Save topic" }).click();
  await expect(topicDrawer).toHaveCount(0);
  expect(revisionPayloads).toHaveLength(1);

  // Once all 8 topics are covered, Mark complete becomes the primary header action.
  await expect.poll(() => headerActionNames(page)).toEqual([
    "Edit draft",
    "More actions for Q2 ISMS management review",
    "Mark complete",
  ]);

  // 3. Decisions & actions tab shows empty state when no decisions exist, and Add decision records one.
  await page.getByRole("tab", { name: /^Decisions & actions/ }).click();
  await expectSelectedTabPanel(page, "Management review sections", /^Decisions & actions/);
  await expect(page.getByRole("heading", { name: "No decisions recorded" })).toBeVisible();
  await page.getByRole("button", { name: "Add decision" }).click();
  const decisionDrawer = page.getByRole("dialog", { name: "Add decision" });
  await decisionDrawer.getByLabel("Decision summary").fill("Approve Q3 automation budget for access reviews.");
  await decisionDrawer.getByRole("button", { name: "Add decision" }).click();
  await expect(decisionDrawer).toHaveCount(0);
  await expect(page.getByText("Approve Q3 automation budget for access reviews.")).toBeVisible();
});

test("internal audit revision history shows field diffs and recorded findings between revisions", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const rev1 = makeAudit({ revision: 1, status: "planned", findingCount: 0, summary: null });
  const rev2 = makeAudit({
    revision: 2,
    status: "completed",
    auditDate: "2026-11-24",
    areasCovered: "Change management and quarterly access reviews.",
    evidenceReviewed: "GitHub merge approvals and Okta access review logs.",
    summary: "Access review cadence missed one window.",
    findingCount: 1,
    revisedAt: "2026-11-25T10:00:00Z",
  });
  const detail: InternalAuditDetail = {
    access: operator,
    audit: rev2,
    auditedControls: [],
    scopeEntries: [],
    findings: [
      {
        id: "501",
        auditId: "11",
        auditRevision: 2,
        grade: "minor_nonconformity",
        title: "Quarterly access review completed late",
        description: "Review completed 9 days after schedule.",
        controlId: null,
        controlTitle: "Periodic access review",
        clauseRef: "A.5.18",
        nonconformityIds: [],
        recordedByMemberId: priya.id,
        recordedBy: priya,
        recordedAt: "2026-11-25T09:30:00Z",
      },
    ],
    revisionCount: 2,
  };

  await page.route("**/api/internal-audits/11", (route) =>
    route.fulfill({ json: { access: operator, audit: { ...rev2, ...detail } } }));
  await page.route(/\/api\/internal-audits\/11\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [rev2, rev1], nextBefore: null } }));

  await page.goto("/internal-audits?audit=11&tab=history");
  const historyList = page.getByLabel("Internal audit revisions");
  const changedFields = historyList.getByLabel("Changed fields").first();
  await expect(changedFields).toBeVisible();
  await expect(changedFields).toContainText("Planned");
  await expect(changedFields).toContainText("Completed");
  await expect(changedFields).toContainText("Quarterly access review completed late");

  await historyList.getByRole("button", { name: "Show full revision" }).first().click();
  await expect(historyList.getByLabel("Full revision").first()).toContainText("ISO/IEC 27001 (2022)");
});

test("governance sections update the browser tab title and scope cadence menus per section", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/management-reviews(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, reviews: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, nonconformities: [], total: 0, nextBefore: null } }));

  await page.goto("/internal-audits");
  await expect(page).toHaveTitle("Internal audits · Open Compliance");
  await expect(page.getByRole("button", { name: "More internal audit actions" })).toBeVisible();
  await expect(page.getByLabel("Governance review cadences")).toHaveCount(0);

  await page.goto("/internal-audits?section=reviews");
  await expect(page).toHaveTitle("Management reviews · Open Compliance");
  await expect(page.getByRole("button", { name: "More management review actions" })).toBeVisible();
  await expect(page.getByLabel("Governance review cadences")).toHaveCount(0);

  await page.goto("/internal-audits?section=corrective-actions");
  await expect(page).toHaveTitle("Corrective actions · Open Compliance");
  await expect(page.getByRole("button", { name: /^More .* actions$/ })).toHaveCount(0);
});

test("corrective action owner saves inline via OwnerField and prompts reload on 409 stale revision", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  let nc = makeNonconformity({ id: "31", revision: 1, ownerMemberId: priya.id, owner: priya });
  let failConflict = false;
  const revisionWrites: Record<string, unknown>[] = [];

  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: { ...nc, ...makeNonconformityDetail(nc) } } }));
  await page.route("**/api/nonconformities/31/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    revisionWrites.push(body);
    if (failConflict) {
      return route.fulfill({ status: 409, json: { error: "stale_revision" } });
    }
    const nextOwner = body.ownerMemberId === lena.id ? lena : priya;
    nc = { ...nc, revision: nc.revision + 1, ownerMemberId: nextOwner.id, owner: nextOwner };
    return route.fulfill({ status: 201, json: { access: operator, nonconformity: { ...nc, ...makeNonconformityDetail(nc) } } });
  });

  await page.goto("/internal-audits?nonconformity=31");
  const ownerField = page.getByRole("combobox", { name: "Owner: Priya Shah" });
  await expect(ownerField).toBeVisible();
  await ownerField.click();
  await page.getByRole("option", { name: /Lena Fischer/ }).click();

  await expect(page.getByRole("region", { name: "Notifications" }).getByText("Owner updated.")).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Owner: Lena Fischer" })).toBeVisible();
  expect(revisionWrites[0]).toMatchObject({ expectedRevision: 1, ownerMemberId: lena.id });

  // A 409 conflict preserves the displayed owner and offers Reload.
  failConflict = true;
  await page.getByRole("combobox", { name: "Owner: Lena Fischer" }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  const notifications = page.getByRole("region", { name: "Notifications" });
  await expect(notifications.getByText("The record changed since you opened it.")).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Owner: Lena Fischer" })).toBeVisible();
});

test("management review history diffs action count and link-only revisions and avoids false no-change text for unseen changes", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const rev1 = makeReview([], {
    revision: 1,
    actionsCount: 0,
    openActionsCount: 0,
    internalAuditIds: ["11"],
    nonconformityIds: [],
    revisedAt: "2026-12-01T10:00:00Z",
  });
  const rev2 = makeReview([], {
    revision: 2,
    actionsCount: 1,
    openActionsCount: 1,
    internalAuditIds: ["11"],
    nonconformityIds: [],
    revisedAt: "2026-12-02T10:00:00Z",
  });
  const rev3 = makeReview([], {
    revision: 3,
    actionsCount: 1,
    openActionsCount: 0,
    internalAuditIds: ["11"],
    nonconformityIds: [],
    revisedAt: "2026-12-03T10:00:00Z",
  });
  const rev4 = makeReview([], {
    revision: 4,
    actionsCount: 1,
    openActionsCount: 0,
    internalAuditIds: ["11", "12"],
    nonconformityIds: ["31"],
    revisedAt: "2026-12-04T10:00:00Z",
  });
  const detail: ManagementReviewDetail = {
    access: operator,
    review: rev4,
    actions: [
      {
        id: "701",
        reviewId: "21",
        title: "Automate quarterly evidence reminders",
        description: null,
        ownerMemberId: priya.id,
        owner: priya,
        dueOn: "2026-12-20",
        overdue: false,
        status: "completed",
        completedByMemberId: priya.id,
        completedBy: priya,
        completedAt: "2026-12-03T10:00:00Z",
        createdByMemberId: priya.id,
        createdBy: priya,
        createdAt: "2026-12-02T10:00:00Z",
      },
    ],
    linkedAudits: [
      { id: "11", title: "Annual access audit", status: "completed", plannedDate: "2026-11-10", auditDate: "2026-11-12" },
      { id: "12", title: "Change control audit", status: "planned", plannedDate: "2026-12-15", auditDate: null },
    ],
    linkedNonconformities: [
      { id: "31", title: "Late access review", status: "open", severity: "high", dueOn: "2026-12-22", overdue: false },
    ],
    revisionCount: 4,
  };

  await page.route("**/api/management-reviews/21", (route) =>
    route.fulfill({ json: { access: operator, review: { ...rev4, ...detail } } }));
  await page.route(/\/api\/management-reviews\/21\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [rev4, rev3, rev2, rev1], nextBefore: null } }));

  await page.goto("/internal-audits?review=21&tab=history");
  const list = page.getByLabel("Management review revisions");
  const rows = list.getByRole("listitem");
  await expect(rows).toHaveCount(4);

  // Rev 4 (link-only revision): shows linked internal audits and linked corrective actions.
  const rev4Changes = rows.nth(0).getByLabel("Changed fields");
  await expect(rev4Changes).toContainText("Linked internal audits");
  await expect(rev4Changes).toContainText("IA-12 · Change control audit");
  await expect(rev4Changes).toContainText("Linked corrective actions");
  await expect(rev4Changes).toContainText("NC-31 · Late access review");
  await expect(rows.nth(0)).not.toContainText("No fields changed.");

  // Rev 3 (action completed): shows open->completed transition in Assigned actions.
  const rev3Changes = rows.nth(1).getByLabel("Changed fields");
  await expect(rev3Changes).toContainText("Assigned actions");
  await expect(rev3Changes).toContainText("1 action (1 open)");
  await expect(rev3Changes).toContainText("1 action (1 completed)");

  // Rev 2 (action added): shows None -> 1 action (1 open).
  const rev2Changes = rows.nth(2).getByLabel("Changed fields");
  await expect(rev2Changes).toContainText("Assigned actions");
  await expect(rev2Changes).toContainText("None");
  await expect(rev2Changes).toContainText("1 action (1 open)");

  // Show full revision includes Assigned actions and linked records.
  await rows.nth(0).getByRole("button", { name: "Show full revision" }).click();
  const rev4Snapshot = rows.nth(0).getByLabel("Full revision");
  await expect(rev4Snapshot).toContainText("Assigned actions");
  await expect(rev4Snapshot).toContainText("1 action (1 completed)");
  await expect(rev4Snapshot).toContainText("IA-12 · Change control audit");

  // Scoped reviewer viewing a revision where only unshared links changed must never see "No fields changed."
  const reviewerAccess: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "ines-auditor",
    role: "reviewer",
  };
  const scopedRev1 = makeReview([], { revision: 1, internalAuditIds: ["11"], nonconformityIds: [] });
  const scopedRev2 = makeReview([], { revision: 2, internalAuditIds: ["11"], nonconformityIds: [], revisedAt: "2026-12-02T10:00:00Z" });
  await page.unroute("**/api/session");
  await page.unroute("**/api/management-reviews/21");
  await page.unroute(/\/api\/management-reviews\/21\/revisions(?:\?|$)/);
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerAccess }));
  await page.route("**/api/management-reviews/21", (route) =>
    route.fulfill({ json: { access: reviewerAccess, review: { ...scopedRev2, ...makeReviewDetail(scopedRev2), revisionCount: 2 } } }));
  await page.route(/\/api\/management-reviews\/21\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: reviewerAccess, revisions: [scopedRev2, scopedRev1], nextBefore: null } }));

  await page.goto("/internal-audits?review=21&tab=history");
  const scopedRows = page.getByLabel("Management review revisions").getByRole("listitem");
  await expect(scopedRows).toHaveCount(2);
  await expect(scopedRows.nth(0)).not.toContainText("No fields changed.");
});

test("internal audit history diffs auditor affiliation, member linkage, conflict reason, and link changes, and snapshots include missing fields", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const rev1 = makeAudit({
    revision: 1,
    auditorMemberId: null,
    auditor: null,
    auditorName: "Nadia Okafor",
    auditorAffiliation: "Synthetic Assurance Advisory",
    auditedControlIds: ["101"],
    scopeEntryIds: ["201"],
  });
  const rev2 = makeAudit({
    revision: 2,
    auditorMemberId: null,
    auditor: null,
    auditorName: "Nadia Okafor",
    auditorAffiliation: "Independent Assurance LLP",
    auditedControlIds: ["101"],
    scopeEntryIds: ["201"],
    revisedAt: "2026-11-02T09:00:00Z",
  });
  const rev3 = makeAudit({
    revision: 3,
    auditorMemberId: priya.id,
    auditor: priya,
    auditorName: priya.displayName,
    auditorAffiliation: "Internal Audit",
    independenceConflictControlIds: ["101"],
    independenceConflictReason: "Peer reviewer checked every workpaper independently.",
    testingGuardrails: "Use read-only production replicas only.",
    auditedControlIds: ["101"],
    scopeEntryIds: ["201"],
    revisedAt: "2026-11-03T09:00:00Z",
  });
  const rev4 = makeAudit({
    revision: 4,
    auditorMemberId: priya.id,
    auditor: priya,
    auditorName: priya.displayName,
    auditorAffiliation: "Internal Audit",
    independenceConflictControlIds: ["101"],
    independenceConflictReason: "Peer reviewer checked every workpaper independently.",
    testingGuardrails: "Use read-only production replicas only.",
    auditedControlIds: ["101", "102"],
    scopeEntryIds: ["202"],
    revisedAt: "2026-11-04T09:00:00Z",
  });
  const detail: InternalAuditDetail = {
    access: operator,
    audit: rev4,
    auditedControls: [
      { id: "101", title: "Quarterly access review", ownerMemberId: priya.id, owner: priya, independenceConflict: true },
      { id: "102", title: "Production change approval", ownerMemberId: lena.id, owner: lena, independenceConflict: false },
    ],
    scopeEntries: [
      { id: "202", kind: "system", name: "Billing ledger" },
    ],
    findings: [],
    revisionCount: 4,
  };

  await page.route("**/api/internal-audits/11", (route) =>
    route.fulfill({ json: { access: operator, audit: { ...rev4, ...detail } } }));
  await page.route(/\/api\/internal-audits\/11\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [rev4, rev3, rev2, rev1], nextBefore: null } }));
  // "Identity directory" was retired after revision 3 linked it, so only a read that asks for
  // every entry (status=all) returns it. The history must still name it.
  const scopeReads: string[] = [];
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    scopeReads.push(url.search);
    const everyEntry = url.searchParams.get("status") === "all";
    return route.fulfill({
      json: {
        access: operator,
        entries: [
          {
            id: "202",
            kind: "system",
            name: "Billing ledger",
            description: "Core billing ledger.",
            createdAt: "2026-10-01T09:00:00Z",
            createdByMemberId: priya.id,
            createdBy: priya,
            revision: 1,
            revisedAt: "2026-10-01T09:00:00Z",
            revisedByMemberId: priya.id,
            revisedBy: priya,
            status: "active",
            latestPeriodId: "2",
            inScopeFrom: "2026-10-01",
            retiredOn: null,
            linkedControls: 1,
            linkedRisks: 0,
          },
          ...(everyEntry ? [{
            id: "201",
            kind: "system",
            name: "Identity directory",
            description: "Primary workforce identity directory.",
            createdAt: "2026-10-01T09:00:00Z",
            createdByMemberId: priya.id,
            createdBy: priya,
            revision: 1,
            revisedAt: "2026-10-01T09:00:00Z",
            revisedByMemberId: priya.id,
            revisedBy: priya,
            status: "retired",
            latestPeriodId: "1",
            inScopeFrom: "2026-10-01",
            retiredOn: "2026-11-03",
            linkedControls: 1,
            linkedRisks: 0,
          }] : []),
        ],
        nextBefore: null,
      },
    });
  });

  await page.goto("/internal-audits?audit=11&tab=history");
  const rows = page.getByLabel("Internal audit revisions").getByRole("listitem");
  await expect(rows).toHaveCount(4);

  // Rev 4 (link-only revision): shows Audited controls and Program scope entries diffs,
  // including resolving removed historical scope entries by name instead of raw IDs.
  const rev4Changes = rows.nth(0).getByLabel("Changed fields");
  await expect(rev4Changes).toContainText("Audited controls");
  await expect(rev4Changes).toContainText("Production change approval");
  await expect(rev4Changes).toContainText("Program scope entries");
  await expect(rev4Changes).toContainText("Identity directory");
  await expect(rev4Changes).toContainText("Billing ledger");
  await expect(rows.nth(0)).not.toContainText("No fields changed.");
  expect(scopeReads.every((search) => new URLSearchParams(search).get("status") === "all")).toBe(true);

  // Rev 3: shows member linkage transition + independence conflict reason in diff and snapshot.
  const rev3Changes = rows.nth(1).getByLabel("Changed fields");
  await expect(rev3Changes).toContainText("External");
  await expect(rev3Changes).toContainText("Workspace member");
  await expect(rev3Changes).toContainText("Independence conflict reason");
  await expect(rev3Changes).toContainText("Peer reviewer checked every workpaper independently.");
  await rows.nth(1).getByRole("button", { name: "Show full revision" }).click();
  const rev3Snapshot = rows.nth(1).getByLabel("Full revision");
  await expect(rev3Snapshot).toContainText("Peer reviewer checked every workpaper independently.");
  await expect(rev3Snapshot).toContainText("Use read-only production replicas only.");

  // Rev 2 (affiliation-only change): Was and Now display both affiliations.
  const rev2Changes = rows.nth(2).getByLabel("Changed fields");
  await expect(rev2Changes).toContainText("Synthetic Assurance Advisory");
  await expect(rev2Changes).toContainText("Independent Assurance LLP");

  // Corrective action Show full revision includes Related control.
  const ncWithControl = makeNonconformity({
    id: "31",
    revision: 1,
    controlId: "101",
    controlTitle: "Quarterly access review",
  });
  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: { ...ncWithControl, ...makeNonconformityDetail(ncWithControl) } } }));
  await page.route(/\/api\/nonconformities\/31\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [ncWithControl], nextBefore: null } }));

  await page.goto("/internal-audits?nonconformity=31&tab=history");
  const ncList = page.getByLabel("Corrective action revisions");
  await ncList.getByRole("button", { name: "Show full revision" }).first().click();
  await expect(ncList.getByLabel("Full revision").first()).toContainText("Related control");
  await expect(ncList.getByLabel("Full revision").first()).toContainText("Quarterly access review");
});

test("a corrective action revision a member handover wrote shows its reason beside the owner change", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  const first = makeNonconformity({ id: "31", revision: 1 });
  const second = {
    ...makeNonconformity({
      id: "31", revision: 2, ownerMemberId: lena.id, owner: lena,
      revisedByMemberId: operator.memberId, revisedBy: priya, revisedAt: "2026-12-10T09:00:00Z",
    }),
    handover: { reason: "Priya Shah is leaving; Lena Fischer takes over her corrective actions." },
  };
  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: { ...second, ...makeNonconformityDetail(second) } } }));
  await page.route(/\/api\/nonconformities\/31\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [second, first], nextBefore: null } }));

  await page.goto("/internal-audits?nonconformity=31&tab=history");
  const rows = page.getByLabel("Corrective action revisions").getByRole("listitem");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("Handed over");
  await expect(rows.nth(0).getByLabel("Changed fields")).toContainText("Lena Fischer");
  await expect(rows.nth(0)).toContainText("Priya Shah is leaving; Lena Fischer takes over her corrective actions.");
  await expect(rows.nth(1)).not.toContainText("Handed over");
});

test("multi-page revision history fetches the predecessor across page boundaries for the oldest row on page 1", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const allRevs: InternalAudit[] = Array.from({ length: 31 }, (_, idx) => {
    const revNum = 31 - idx;
    return makeAudit({
      revision: revNum,
      title: revNum === 1 ? "Initial audit title" : revNum === 2 ? "Updated audit title at rev 2" : `Audit revision ${revNum}`,
      revisedAt: `2026-11-${String(Math.min(30, revNum)).padStart(2, "0")}T09:00:00Z`,
    });
  });
  const latest = allRevs[0]!;
  const requestedCursors: (string | null)[] = [];

  await page.route("**/api/internal-audits/11", (route) =>
    route.fulfill({
      json: {
        access: operator,
        audit: {
          ...latest,
          auditedControls: [],
          scopeEntries: [],
          findings: [],
          revisionCount: 31,
        },
      },
    }));
  await page.route(/\/api\/internal-audits\/11\/revisions(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    requestedCursors.push(before);
    if (!before) {
      return route.fulfill({ json: { access: operator, revisions: allRevs.slice(0, 30), nextBefore: "2" } });
    }
    return route.fulfill({ json: { access: operator, revisions: allRevs.slice(30), nextBefore: null } });
  });

  await page.goto("/internal-audits?audit=11&tab=history");
  const rows = page.getByLabel("Internal audit revisions").getByRole("listitem");
  await expect(rows).toHaveCount(30);

  // Oldest row on page 1 (Revision 2) compares against Revision 1 fetched across the page boundary.
  const rev2Row = rows.last();
  await expect(rev2Row).toContainText("Revision 2");
  const rev2Changes = rev2Row.getByLabel("Changed fields");
  await expect(rev2Changes).toBeVisible();
  await expect(rev2Changes).toContainText("Initial audit title");
  await expect(rev2Changes).toContainText("Updated audit title at rev 2");
  expect(requestedCursors).toEqual([null, "2"]);
});

test("EditReviewInputDrawer and AddReviewDecisionDrawer handle 409 management_review_completed with a clear message and refresh", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  let review = makeReview(["supplier_security"]);
  let detailReads = 0;

  await page.route("**/api/management-reviews/21", (route) => {
    detailReads += 1;
    return route.fulfill({ json: { access: operator, review: { ...review, ...makeReviewDetail(review) } } });
  });
  await page.route("**/api/management-reviews/21/revisions", (route) => {
    review = makeReview([], {
      revision: review.revision + 1,
      status: "completed",
      overdue: false,
      completedByMemberId: lena.id,
      completedBy: lena,
      completedAt: "2026-12-08T12:00:00Z",
    });
    return route.fulfill({ status: 409, json: { error: "management_review_completed" } });
  });

  // 1. EditReviewInputDrawer surfaces the completed-review message and refreshes the record.
  await page.goto("/internal-audits?review=21");
  await page.getByRole("button", { name: /^Edit \d+\. Third-party and supplier security status$/ }).click();
  const topicDrawer = page.getByRole("dialog", { name: "Edit review topic" });
  const readsBeforeTopicSubmit = detailReads;
  await topicDrawer.getByRole("combobox", { name: "Topic status" }).click();
  await page.getByRole("option", { name: "Addressed" }).click();
  await topicDrawer.getByLabel("Summary").fill("Supplier security reviewed.");
  await topicDrawer.getByRole("button", { name: "Save topic" }).click();

  await expect(topicDrawer.getByRole("alert")).toContainText("This management review is already completed and cannot be edited.");
  await expect.poll(() => detailReads).toBeGreaterThan(readsBeforeTopicSubmit);
  await topicDrawer.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Discard changes" }).click();
  await expect(topicDrawer).toHaveCount(0);

  // 2. AddReviewDecisionDrawer surfaces the same message and refreshes the record.
  review = makeReview(["supplier_security"]);
  await page.goto("/internal-audits?review=21&tab=decisions");
  await page.getByRole("button", { name: "Add decision" }).click();
  const decisionDrawer = page.getByRole("dialog", { name: "Add decision" });
  const readsBeforeDecisionSubmit = detailReads;
  await decisionDrawer.getByLabel("Decision summary").fill("Approve additional compliance budget.");
  await decisionDrawer.getByRole("button", { name: "Add decision" }).click();

  await expect(decisionDrawer.getByRole("alert")).toContainText("This management review is already completed and cannot be edited.");
  await expect.poll(() => detailReads).toBeGreaterThan(readsBeforeDecisionSubmit);

  // Closing the drawer reveals the refreshed Completed state with draft actions removed.
  await decisionDrawer.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Discard changes" }).click();
  await expect(decisionDrawer).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit draft" })).toHaveCount(0);
});

test("comma-separated governance filter URLs unwind peek history cleanly on close", async ({ page }) => {
  await mockBaseWorkspace(page, operator);

  const openNc = makeNonconformity({ id: "31", title: "Open access gap", status: "open" });
  const doneNc = makeNonconformity({ id: "32", title: "Completed logging fix", status: "action_completed" });
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, audits: [], total: 0, nextBefore: null } }));
  await page.route(/\/api\/nonconformities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, nonconformities: [openNc, doneNc], total: 2, nextBefore: null } }));
  await page.route("**/api/nonconformities/31", (route) =>
    route.fulfill({ json: { access: operator, nonconformity: { ...openNc, ...makeNonconformityDetail(openNc) } } }));

  await page.goto("/audits/internal");
  await expect(page.getByRole("heading", { name: "Audits", exact: true, level: 1 })).toBeVisible();

  await page.goto("/audits/internal?section=corrective-actions&status=open,action_completed");
  const table = page.getByRole("table", { name: "Corrective actions" });
  const rowLink = table.getByRole("link", { name: "Open access gap", exact: true });
  await expect(rowLink).toBeVisible();

  await rowLink.click();
  await expect(peekPanel(page)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peekPanel(page)).toHaveCount(0);

  // One Back must return directly to the prior Internal audits view, not reopen the peek.
  await page.goBack();
  await expect(page).toHaveURL(/\/audits\/internal$/);
  await expect(peekPanel(page)).toHaveCount(0);
});
