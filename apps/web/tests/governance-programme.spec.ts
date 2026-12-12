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
  await expect.poll(() => headerActionNames(page)).toEqual(["Edit details", "Record effectiveness review"]);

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
  await expect.poll(() => headerActionNames(page)).toEqual(["Record effectiveness review", "Edit details"]);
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

  // 2. Incomplete draft leads with Edit draft, and per-topic Edit updates just that topic.
  await page.goto("/internal-audits?review=21");
  await expect.poll(() => headerActionNames(page)).toEqual([
    "Edit draft",
    "Mark complete",
    "More actions for Q2 ISMS management review",
  ]);

  await page.getByRole("button", { name: "Edit Third-party and supplier security status" }).click();
  const topicDrawer = page.getByRole("dialog", { name: "Edit review topic" });
  await topicDrawer.getByRole("combobox", { name: "Topic status" }).click();
  await page.getByRole("option", { name: "Addressed" }).click();
  await topicDrawer.getByLabel("Summary").fill("Reviewed tier-1 supplier assessments with zero overdue items.");
  await topicDrawer.getByRole("button", { name: "Save topic" }).click();
  await expect(topicDrawer).toHaveCount(0);
  expect(revisionPayloads).toHaveLength(1);

  // Once all 8 topics are covered, Mark complete becomes the primary header action.
  await expect.poll(() => headerActionNames(page)).toEqual([
    "Mark complete",
    "Edit draft",
    "More actions for Q2 ISMS management review",
  ]);

  // 3. Decisions & actions tab shows empty state when no decisions exist, and Add decision records one.
  await page.getByRole("button", { name: /^Decisions & actions/ }).click();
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
