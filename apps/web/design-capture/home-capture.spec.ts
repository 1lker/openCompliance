/*
 * Shots of the operator Home on mocked APIs with demo-like data (not part of the test suite).
 * Start the dev server on 4173 (`pnpm exec vite --host 127.0.0.1 --port 4173`), then
 * `NAME=after OUT=/tmp/shots pnpm exec playwright test -c design-capture/pw.config.ts home-capture`.
 * Writes `<NAME>-<width>.png` for 1728, 1440, 768 and 360, `<NAME>-1440-dark.png`, and `<NAME>-empty-<width>.png` for a
 * new workspace's first run at 1440 and 360 (full page, 2x).
 */
import { test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { releasedTeam } from "../tests/support/auditTeam";
import { mockOperatorWorkspace, operator as emptyOperator } from "../tests/support/headerViews";
import { memberDirectory } from "../tests/support/memberList";
import { person } from "../tests/support/people";

type Pack = components["schemas"]["PackSummary"];
type Count = components["schemas"]["SetupChecklistCount"];
type Step = components["schemas"]["SetupChecklistStep"];

const NOW = "2026-12-16T09:53:00Z";
const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "ilker", role: "operator" };
const ilker = person("ilker", "Ilker Demir");
const priya = person("priya-shah", "Priya Shah");
const marco = person("marco-alvarez", "Marco Alvarez");

function item(overrides: Partial<WorkItem> & Pick<WorkItem, "kind" | "primaryAction" | "id" | "title">): WorkItem {
  return {
    parentId: null, revision: null, checkId: null, evidenceRevisionDigest: null, detail: null,
    dueOn: null, waitingSince: null, count: 1, owner: ilker, ownerActive: true, ...overrides,
  };
}
const group = (items: WorkItem[], total = items.length, nextCursor: string | null = null): WorkGroup =>
  ({ total, items, nextCursor });

const overdue = [
  item({ kind: "corrective_action", primaryAction: "open_corrective_action", id: "ca-7", title: "Automate quarterly access review reminders", dueOn: "2026-12-06" }),
  item({ kind: "data_subject_request", primaryAction: "open_data_subject_request", id: "dsr-103", title: "DSR-2026-0103", dueOn: "2026-12-06" }),
  item({ kind: "vulnerability", primaryAction: "open_vulnerability", id: "vul-41", title: "Outdated image library in the label worker", dueOn: "2026-12-08", owner: priya }),
  item({ kind: "control_review", primaryAction: "review_control", id: "ctl-9", revision: 3, title: "Periodic access review", dueOn: "2026-12-09" }),
  item({ kind: "management_review", primaryAction: "open_management_review", id: "mr-4", title: "Q4 project security review", dueOn: "2026-12-11", owner: null, ownerActive: null }),
];
const dueToday = [
  item({ kind: "evidence_request", primaryAction: "upload_evidence", id: "er-12", parentId: "12", title: "Independent approval of production changes", dueOn: "2026-12-16", owner: marco }),
];
const waiting = [
  item({ kind: "connector_attention", primaryAction: "open_connection", id: "kandji", title: "Kandji (Iru)", waitingSince: "2026-12-16", owner: null, ownerActive: null }),
  item({
    kind: "failed_check", primaryAction: "open_check", id: "chk-881", checkId: "chk-881",
    title: "Organization requires IP access lists for the Atlas Administration API and no credential allows unrestricted CIDRs",
    detail: "Open Compliance", waitingSince: "2026-12-16", owner: null, ownerActive: null,
  }),
  item({ kind: "vendor_review", primaryAction: "record_vendor_review", id: "v-3", title: "Ledger Payroll", waitingSince: "2026-12-01", owner: priya }),
];
const upcoming = Array.from({ length: 70 }, (_, index) =>
  item({ kind: "control_review", primaryAction: "review_control", id: `ctl-${100 + index}`, revision: 1, title: `Control review ${index + 1}`, dueOn: "2027-01-12" }));
const noDate = Array.from({ length: 56 }, (_, index) =>
  item({ kind: "risk_owner", primaryAction: "assign_owner", id: `r-${index}`, title: `Risk ${index + 1}`, owner: null, ownerActive: null }));

// 5 overdue + 1 due today + 62 waiting + 70 upcoming + 56 undated = 194 open.
const teamWork: MyWork = {
  access: operator,
  asOf: NOW,
  dueSoonDays: null,
  asked: ["control_review", "evidence_request", "corrective_action", "data_subject_request", "vulnerability", "management_review", "connector_attention", "failed_check", "vendor_review", "risk_owner"],
  groups: {
    overdue: group(overdue),
    dueToday: group(dueToday),
    dueSoon: group([]),
    upcoming: group(upcoming),
    waiting: group(waiting, 62, "2026-12-01|vendor_review|v-3"),
    noDate: group(noDate),
  },
};
const myWork: MyWork = {
  ...teamWork,
  groups: { ...teamWork.groups, overdue: group(overdue.slice(0, 2)), waiting: group([], 0), upcoming: group([], 0), noDate: group([], 0) },
};

const engagement = {
  ...releasedTeam,
  id: "eng-soc2-dec", workspaceId: operator.workspaceId, title: "SOC 2 change approval review, December 2026",
  state: "in_review", periodState: "in_progress", periodFrom: "2026-12-01", periodUntil: "2027-01-01",
  createdByMemberId: operator.memberId, createdBy: ilker, createdAt: "2026-11-20T10:00:00Z",
  reviewItems: 3, itemsToReview: 1, reviewedItems: 2, flaggedItems: 1,
};
const requests = Array.from({ length: 5 }, (_, index) => ({
  id: String(index + 1), number: index + 1, title: `Change sample ${index + 1}`, detail: "", state: "open",
  controlId: null, controlTitle: null, populationId: null, sampleOrdinal: null, sampleLabel: null,
  auditorDueOn: null, dueState: "none", internalDueOn: index ? null : "2026-12-10",
  internalDueState: index ? "none" : "overdue", owner: null, importKey: null,
  requestedBy: person("auditor", "Auditor"), requestedByRole: "reviewer",
  requestedAt: engagement.createdAt, stateChangedAt: engagement.createdAt, messageCount: 0, sentAnswers: 0,
}));

function pack(framework: string, edition: string, name: string, met: number, applicable: number): Pack {
  return {
    origin: "shipped", framework, edition, name, requirementCount: applicable, mappedRequirementCount: applicable,
    active: true, activation: null, recorded: null, licenceNote: "", sourceNote: "",
    readiness: { met, applicable, percent: Math.floor((met / applicable) * 100), dueSoon: 0, notMet: applicable - met, notApplicable: 0 },
  } as Pack;
}
const packs = [
  pack("aicpa-soc2-security", "2017", "SOC 2 Security (Common Criteria)", 3, 33),
  pack("iso-iec-27001", "2022", "ISO/IEC 27001", 12, 100),
  pack("eu-gdpr", "2016", "GDPR", 3, 43),
];

const count = (done: number, total: number): Count => ({ done, total });
const step = (key: Step["key"], counts: Count[], state: Step["state"]): Step => ({ key, state, counts });
// 4 of 9 stages done; the people stage holds 0 of 1 policy acknowledgements.
const checklist = {
  access: operator, asOf: NOW, complete: false,
  stages: [
    { key: "frameworks_and_scope", steps: [step("frameworks_active", [count(3, 12)], "done"), step("scope_recorded", [count(4, 4)], "done"), step("applicability_recorded", [count(176, 176)], "done")] },
    { key: "controls_and_owners", steps: [step("requirements_mapped", [], "done"), step("owners_assigned", [count(62, 62)], "done"), step("reviews_scheduled", [count(62, 62)], "done")] },
    { key: "policies", steps: [step("policies_in_force", [], "done")] },
    { key: "evidence", steps: [step("evidence_collected", [{ framework: { origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security" }, done: 21, total: 34 }], "to_do")] },
    { key: "people", steps: [step("policies_acknowledged", [count(0, 1)], "to_do"), { key: "training_completed", state: "not_available", counts: [] }] },
    { key: "systems", steps: [step("connectors_working", [count(5, 6)], "to_do")] },
    { key: "vendors", steps: [step("vendors_tiered", [count(4, 4)], "done")] },
    { key: "risks", steps: [step("risks_assessed", [count(7, 9)], "to_do"), { key: "risks_approved", state: "not_available", counts: [] }] },
    { key: "audit", steps: [step("auditor_invited", [count(0, 1)], "to_do"), { key: "auditor_request_list_ready", state: "not_available", counts: [] }] },
  ],
};

function event(id: string, kind: string, recordedAt: string, member: typeof priya | null, extra: Record<string, unknown>) {
  const blank = Object.fromEntries([
    "actor", "previousMemberId", "previousMember", "reviewer", "checkId", "checkTitle", "externalFindingId", "externalFindingTitle",
    "auditEngagementId", "auditEngagementTitle", "auditItemId", "reportFileId", "accessChangeReason", "accessEndsOn", "vendorName",
    "googleAdministrator", "googleRosterDecision", "googleRosterReason", "controlId", "controlRevision", "controlTitle", "policyId",
    "policyRevision", "policyTitle", "documentId", "documentVersion", "documentTitle", "applicabilityStatementId", "statementTitle",
    "iso27001SoaTitle", "riskSnapshotTitle", "riskTreatmentItemTitle", "ismsObjectiveTitle", "githubRepositoryName", "apiTokenName",
    "apiTokenRefusal", "testRuleId", "testTitle", "testSettingLabel", "testSettingBefore", "testSettingAfter", "customRuleId",
    "customRuleTitle", "evidenceRequestPrompt", "previousDueOn", "dueOn", "dueChangeReason", "exceptionDecision", "riskId", "riskTitle",
    "riskAcceptance", "signInThrottle", "restoreDrill", "incidentId", "incidentTitle", "vulnerabilityId", "vulnerabilityTitle", "dsrRef",
    "internalAuditTitle", "managementReviewTitle", "nonconformityTitle", "actorMemberId",
  ].map((key) => [key, null]));
  return { ...blank, id, kind, recordedAt, member, memberId: member?.id ?? "system", ...extra };
}
const events = [
  event("60", "policy_revision_published", "2026-12-16T09:25:00Z", priya, { policyId: "42", policyRevision: 4, policyTitle: "Access control policy" }),
  event("59", "control_created", "2026-12-16T08:40:00Z", ilker, { controlId: "701", controlRevision: 1, controlTitle: "Production change approval" }),
  event("58", "member_added", "2026-12-15T16:10:00Z", marco, { actorMemberId: priya.id, actor: priya }),
  event("57", "okta_collected", "2026-12-15T07:30:00Z", null, {}),
];

async function routeHome(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...operator, displayName: "Ilker Demir" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: {
    access: operator, total: 1329, passed: 967, failed: 271, insufficientEvidence: 91, repositoryCount: 14, tenantCount: 3,
    latestCheckedAt: "2026-12-16T09:51:00Z", recentChecks: [],
    nextAuditMilestone: { engagementId: engagement.id, engagementTitle: engagement.title, kind: "period_ends", date: "2027-01-01" },
  } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: myWork }));
  await page.route("**/api/my-work?scope=everyone", (route) => route.fulfill({ json: { ...teamWork, scope: "everyone" } }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: operator, packs } }));
  await page.route("**/api/workspace/setup-checklist", (route) => route.fulfill({ json: checklist }));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));
  await page.route("**/api/audit-engagements?*", (route) => route.fulfill({
    json: { access: operator, engagements: [engagement], nextAfter: null },
  }));
  await page.route(`**/api/audit-engagements/${engagement.id}/requests`, (route) => route.fulfill({ json: { access: operator, requests } }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  const scope = { workspaceId: operator.workspaceId, memberId: operator.memberId };
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({ json: {
    ...scope, configured: false, repository: null, scopeStatus: "not_configured", lastVerifiedAt: null,
    asOf: NOW, coverage: null, cadence: null, freshness: "unknown",
  } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ json: {
    ...scope, configured: false, requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null,
  } }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ json: { ...scope, tasks: [], nextBefore: null } }));
}

const OUT = process.env.OUT ?? "/tmp/home-shots";
const NAME = process.env.NAME ?? "after";

async function shoot(page: Page, width: number, height: number, path: string) {
  await page.waitForTimeout(800);
  await page.addStyleTag({ content: "*,*::before,*::after{transition:none!important;animation:none!important;caret-color:transparent!important}" });
  // The page scrolls inside its content pane: grow the viewport by what the pane hides, for a full-page shot.
  const hidden = await page.evaluate(() => Math.max(0, ...Array.from(document.querySelectorAll<HTMLElement>("*")).map((el) => {
    const style = getComputedStyle(el);
    return style.overflowY === "auto" || style.overflowY === "scroll" ? el.scrollHeight - el.clientHeight : 0;
  })));
  if (hidden > 0) await page.setViewportSize({ width, height: height + hidden });
  await page.waitForTimeout(300);
  await page.screenshot({ path, fullPage: true });
}

for (const shot of [
  { suffix: "1728", width: 1728, height: 1080, scheme: "light" as const },
  { suffix: "1440", width: 1440, height: 900, scheme: "light" as const },
  { suffix: "768", width: 768, height: 1024, scheme: "light" as const },
  { suffix: "360", width: 360, height: 800, scheme: "light" as const },
  { suffix: "1440-dark", width: 1440, height: 900, scheme: "dark" as const },
]) {
  test(`home ${shot.suffix}`, async ({ browser }) => {
    const context = await browser.newContext({
      viewport: { width: shot.width, height: shot.height }, deviceScaleFactor: 2, colorScheme: shot.scheme,
    });
    const page = await context.newPage();
    await page.clock.setFixedTime(new Date(NOW));
    await routeHome(page);
    await page.goto("/");
    await page.getByRole("heading", { level: 1, name: "Home" }).waitFor();
    await page.getByRole("link", { name: overdue[0]!.title }).first().waitFor();
    await page.getByText("2 of 3 reviewed").first().waitFor();
    await page.getByText(/^GDPR/).first().waitFor();
    await shoot(page, shot.width, shot.height, `${OUT}/${NAME}-${shot.suffix}.png`);
    await context.close();
  });
}

// A new workspace: nothing recorded yet, no company profile, website or other member, so the setup flow opens once; Home then offers it in one row.
for (const shot of [
  { suffix: "empty-1440", width: 1440, height: 900 },
  { suffix: "empty-360", width: 360, height: 800 },
]) {
  test(`home ${shot.suffix}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: shot.width, height: shot.height }, deviceScaleFactor: 2 });
    const page = await context.newPage();
    await page.clock.setFixedTime(new Date(NOW));
    await mockOperatorWorkspace(page);
    await page.route("**/api/program/profile", (route) => route.fulfill({ json: { access: emptyOperator, profile: null } }));
    await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({ json: memberDirectory(emptyOperator, [{
      memberId: emptyOperator.memberId, displayName: "Priya Shah", contactEmail: null, role: "operator", presets: ["administrator"],
      deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: null, exampleRoster: false,
    }]) }));
    await page.route("**/api/workspace/brand", (route) => route.fulfill({ json: { website: null, logo: null } }));
    await page.goto("/");
    await page.getByRole("button", { name: "Set up later" }).click();
    await page.getByRole("heading", { level: 1, name: "Home" }).waitFor();
    await page.getByRole("region", { name: "Finish setting up", exact: true }).waitFor();
    await shoot(page, shot.width, shot.height, `${OUT}/${NAME}-${shot.suffix}.png`);
    await context.close();
  });
}
