import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import { navigationToggle, railLink, readRailPages } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import {
  EVIDENCE_CLASS_READ_REQUIRES,
} from "../src/evidence-retention/classScope";
import {
  ADOPT_STARTER_CONTROLS_REQUIRES, CHANGE_CONTROL_REQUIRES, changesControl, CREATE_CONTROL_REQUIRES,
  DPIA_APPROVAL_REQUIRES, lacksViewCapability, MANAGE_ACCESS_REVIEWS_REQUIRES, MANAGE_CONTROL_REQUIRES, meets, reachesSection,
  READ_VENDOR_CATALOG_REQUIRES, sectionRequirements, viewRequirements,
} from "../src/workspace-session/capabilities";
import { controlHealth } from "./support/controlHealth";
import { person } from "./support/people";

type OpenApi = { paths: Record<string, Record<string, Record<string, unknown>>> };

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as OpenApi;

function contractRequirement(route: string): unknown {
  const [method = "", path = ""] = route.split(" ");
  return openapi.paths[path]?.[method.toLowerCase()]?.["x-required-capability"];
}

test("every view hides by the capability its route requires in the contract", () => {
  const entries = Object.entries(viewRequirements);
  expect(entries.length).toBeGreaterThan(0);
  for (const [view, requirement] of entries) {
    expect(contractRequirement(requirement.route), `${view}: ${requirement.route}`).toBe(requirement.requires);
  }
  expect(contractRequirement("POST /api/controls")).toBe(CREATE_CONTROL_REQUIRES);
  expect(contractRequirement("POST /api/starter-controls/adoptions")).toBe(ADOPT_STARTER_CONTROLS_REQUIRES);
  expect(contractRequirement("GET /api/vendors/catalog")).toBe(READ_VENDOR_CATALOG_REQUIRES);
  expect(contractRequirement("POST /api/processing-activities/{id}/dpia/screenings")).toBe(DPIA_APPROVAL_REQUIRES);
  expect(contractRequirement("POST /api/processing-activities/{id}/dpia/records")).toBe(DPIA_APPROVAL_REQUIRES);
  expect(contractRequirement("POST /api/access-reviews")).toBe(MANAGE_ACCESS_REVIEWS_REQUIRES);
  expect(contractRequirement("POST /api/access-reviews/{id}/sign-off")).toBe(MANAGE_ACCESS_REVIEWS_REQUIRES);
  expect(contractRequirement("POST /api/access-reviews/{id}/evidence")).toBe(MANAGE_ACCESS_REVIEWS_REQUIRES);
  for (const action of [
    "revisions", "evidence-links", "manual-evidence", "prowler-evidence", "document-pins", "evidence-items",
    "evidence-items/library-changes", "evidence-items/{item}/revisions", "evidence-items/{item}/documents",
    "evidence-items/{item}/checks", "reviews",
    "evidence-requests", "evidence-requests/{evidence_request_id}/review",
  ]) {
    expect(contractRequirement(`POST /api/controls/{id}/${action}`), action).toBe(CHANGE_CONTROL_REQUIRES);
  }
  expect(contractRequirement("PUT /api/controls/{id}/review-interval")).toBe(CHANGE_CONTROL_REQUIRES);
  // A review's remediation item is opened, reassigned and closed by program management.
  expect(contractRequirement("POST /api/remediations/{id}/close")).toBe(sectionRequirements.assignRemediation.requires);
  // The check's verification bundle downloads beside its export, to the same members.
  expect(contractRequirement("POST /api/checks/{id}/bundle")).toBe(sectionRequirements.exportCheck.requires);
  for (const route of [
    "PUT /api/connectors/entra/schedule", "POST /api/connectors/entra/runs", "POST /api/connectors/entra/roster/{objectId}",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.entra?.requires);
  }
  for (const route of [
    "POST /api/connectors/okta/schedule", "POST /api/connectors/okta/runs", "POST /api/connectors/okta/roster/{userId}",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.okta?.requires);
  }
  for (const route of [
    "POST /api/connectors/jumpcloud/connect", "POST /api/connectors/jumpcloud/verify",
    "POST /api/connectors/jumpcloud/runs", "POST /api/connectors/jumpcloud/schedule",
    "POST /api/connectors/jumpcloud/disconnect",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.jumpcloud?.requires);
  }
  for (const [view, prefix] of [
    ["supabase", "supabase"], ["vercel", "vercel"], ["cloudflare", "cloudflare"], ["netlify", "netlify"],
  ] as const) {
    for (const route of [`POST /api/connectors/${prefix}/schedule`, `POST /api/connectors/${prefix}/runs`]) {
      expect(contractRequirement(route), route).toBe(viewRequirements[view]?.requires);
    }
  }
  for (const [view, prefix] of [
    ["render", "/api/connectors/render"],
    ["digitalocean", "/api/connectors/digitalocean"],
    ["mongodb-atlas", "/api/connectors/mongodb-atlas"],
  ] as const) {
    for (const action of ["connect", "verify", "disconnect", "runs", "schedule"]) {
      const route = `POST ${prefix}/${action}`;
      expect(contractRequirement(route), route).toBe(viewRequirements[view]?.requires);
    }
  }
  for (const route of ["POST /api/connectors/intune/schedule", "POST /api/connectors/intune/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.intune?.requires);
  }
  for (const route of ["POST /api/connectors/jamf-pro/schedule", "POST /api/connectors/jamf-pro/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements["jamf-pro"]?.requires);
  }
  for (const route of ["POST /api/connectors/kandji/schedule", "POST /api/connectors/kandji/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.kandji?.requires);
  }
  for (const route of [
    "POST /api/connectors/azure-devops/connect", "POST /api/connectors/azure-devops/disconnect",
    "POST /api/connectors/azure-devops/runs", "POST /api/connectors/azure-devops/schedule",
    "POST /api/connectors/azure-devops/repositories/{repositoryId}",
    "POST /api/connectors/azure-devops/retrospective-approvals",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements["azure-devops"]?.requires);
  }
  for (const route of [
    "POST /api/connectors/bitbucket/connect", "POST /api/connectors/bitbucket/disconnect",
    "POST /api/connectors/bitbucket/runs", "POST /api/connectors/bitbucket/schedule",
    "POST /api/connectors/bitbucket/repositories/{repositoryUuid}",
    "POST /api/connectors/bitbucket/retrospective-approvals",
    "POST /api/connectors/bitbucket/manual-evidence",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.bitbucket?.requires);
  }
  for (const route of [
    "POST /api/connectors/gitlab/connect", "POST /api/connectors/gitlab/disconnect",
    "POST /api/connectors/gitlab/runs", "POST /api/connectors/gitlab/schedule",
    "POST /api/connectors/gitlab/projects/{projectId}",
    "POST /api/connectors/gitlab/retrospective-approvals",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.gitlab?.requires);
  }
  for (const route of ["POST /api/connectors/crowdstrike-falcon/schedule", "POST /api/connectors/crowdstrike-falcon/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements["crowdstrike-falcon"]?.requires);
  }
  for (const route of ["POST /api/connectors/microsoft-defender-endpoint/schedule", "POST /api/connectors/microsoft-defender-endpoint/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements["microsoft-defender-endpoint"]?.requires);
  }
  for (const route of ["POST /api/connectors/datadog/schedule", "POST /api/connectors/datadog/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.datadog?.requires);
  }
  for (const route of ["POST /api/connectors/knowbe4/schedule", "POST /api/connectors/knowbe4/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.knowbe4?.requires);
  }
  for (const route of ["POST /api/connectors/onepassword/schedule", "POST /api/connectors/onepassword/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.onepassword?.requires);
  }
  for (const route of ["POST /api/connectors/pagerduty/schedule", "POST /api/connectors/pagerduty/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.pagerduty?.requires);
  }
  for (const route of [
    "GET /api/connectors/bamboohr/joiners-and-leavers",
    "POST /api/connectors/bamboohr/schedule",
    "POST /api/connectors/bamboohr/runs",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.bamboohr?.requires);
  }
  for (const route of [
    "GET /api/connectors/deel/joiners-and-leavers",
    "POST /api/connectors/deel/schedule",
    "POST /api/connectors/deel/runs",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.deel?.requires);
  }
  for (const route of ["POST /api/connectors/jira/schedule", "POST /api/connectors/jira/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.jira?.requires);
  }
  for (const route of ["POST /api/connectors/linear/schedule", "POST /api/connectors/linear/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.linear?.requires);
  }
  for (const route of ["POST /api/connectors/snyk/schedule", "POST /api/connectors/snyk/runs"]) {
    expect(contractRequirement(route), route).toBe(viewRequirements.snyk?.requires);
  }
  for (const route of [
    "POST /api/people-joins/screening-imports",
    "POST /api/people-joins/training-imports",
    "POST /api/people-joins/runs",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements["people-joins"]?.requires);
  }
  for (const action of ["evidence-requests/{evidence_request_id}/reassign", "framework-references", "scope-links"]) {
    expect(contractRequirement(`POST /api/controls/{id}/${action}`), action).toBe(MANAGE_CONTROL_REQUIRES);
  }
  // Defining a custom rule is program management; its catalog page reads like the test catalog.
  expect(contractRequirement("POST /api/custom-rules")).toBe(MANAGE_CONTROL_REQUIRES);
  expect(contractRequirement("GET /api/test-catalog/custom-rules")).toBe(viewRequirements.tests?.requires);
  for (const route of [
    "GET /api/retention/preview",
    "GET /api/retention/tombstones",
    "GET /api/retention/legal-holds",
  ]) {
    expect(contractRequirement(route), route).toBe(viewRequirements["evidence-retention"]?.requires);
  }
  for (const [section, requirement] of Object.entries(sectionRequirements)) {
    expect(contractRequirement(requirement.route), `${section}: ${requirement.route}`).toBe(requirement.requires);
  }
  expect(EVIDENCE_CLASS_READ_REQUIRES.uploaded_documents)
    .toBe(`${contractRequirement("GET /api/documents")} & program_management:workspace`);
  expect(EVIDENCE_CLASS_READ_REQUIRES.people_records).toBe(contractRequirement("GET /api/members"));
  for (const route of ["PUT /api/workspace/saml", "PUT /api/workspace/sign-in-providers", "PUT /api/email-settings"]) {
    expect(contractRequirement(route)).toBe("administrator_preset");
  }
  expect(EVIDENCE_CLASS_READ_REQUIRES.activity_log).toBe(contractRequirement("GET /api/workspace/activity"));
});

test("every operation in the contract names its required capability", () => {
  const missing: string[] = [];
  for (const [path, item] of Object.entries(openapi.paths)) {
    for (const [method, operation] of Object.entries(item)) {
      const named = operation["x-required-capability"];
      if (typeof named !== "string" || named.length === 0) missing.push(`${method.toUpperCase()} ${path}`);
    }
  }
  expect(missing).toEqual([]);
});

function member(capabilities: WorkspaceAccess["capabilities"]): WorkspaceAccess {
  return { workspaceId: "northwind", memberId: "omar", role: "operator", presets: ["control_owner"], capabilities };
}

test("a member's served capabilities decide which views they see", () => {
  const controlOwner = member([{ capability: "contribution", reach: "own_controls" }]);
  expect(lacksViewCapability(controlOwner, "controls")).toBe(false);
  expect(lacksViewCapability(controlOwner, "members")).toBe(true);
  expect(lacksViewCapability(controlOwner, "connectors")).toBe(true);
  expect(lacksViewCapability(controlOwner, "entra")).toBe(true);
  expect(lacksViewCapability(controlOwner, "okta")).toBe(true);
  expect(lacksViewCapability(controlOwner, "jumpcloud")).toBe(true);
  expect(lacksViewCapability(controlOwner, "render")).toBe(true);
  expect(lacksViewCapability(controlOwner, "digitalocean")).toBe(true);
  expect(lacksViewCapability(controlOwner, "mongodb-atlas")).toBe(true);
  expect(lacksViewCapability(controlOwner, "intune")).toBe(true);
  expect(lacksViewCapability(controlOwner, "jamf-pro")).toBe(true);
  expect(lacksViewCapability(controlOwner, "kandji")).toBe(true);
  expect(lacksViewCapability(controlOwner, "azure-devops")).toBe(true);
  expect(lacksViewCapability(controlOwner, "bitbucket")).toBe(true);
  expect(lacksViewCapability(controlOwner, "gitlab")).toBe(true);
  expect(lacksViewCapability(controlOwner, "crowdstrike-falcon")).toBe(true);
  expect(lacksViewCapability(controlOwner, "microsoft-defender-endpoint")).toBe(true);
  expect(lacksViewCapability(controlOwner, "datadog")).toBe(true);
  expect(lacksViewCapability(controlOwner, "knowbe4")).toBe(true);
  expect(lacksViewCapability(controlOwner, "onepassword")).toBe(true);
  expect(lacksViewCapability(controlOwner, "pagerduty")).toBe(true);
  expect(lacksViewCapability(controlOwner, "bamboohr")).toBe(true);
  expect(lacksViewCapability(controlOwner, "deel")).toBe(true);
  expect(lacksViewCapability(controlOwner, "jira")).toBe(true);
  expect(lacksViewCapability(controlOwner, "linear")).toBe(true);
  expect(lacksViewCapability(controlOwner, "snyk")).toBe(true);
  expect(lacksViewCapability(controlOwner, "people-joins")).toBe(true);
  expect(lacksViewCapability(controlOwner, "engagements")).toBe(true);
  expect(meets(controlOwner, CREATE_CONTROL_REQUIRES)).toBe(false);
  expect(meets(controlOwner, MANAGE_CONTROL_REQUIRES)).toBe(false);
  expect(meets(controlOwner, READ_VENDOR_CATALOG_REQUIRES)).toBe(false);
  expect(changesControl(controlOwner, { ownerMemberId: "omar" })).toBe(true);
  expect(changesControl(controlOwner, { ownerMemberId: "priya" })).toBe(false);

  const contributor = member([{ capability: "contribution", reach: "assigned_work" }]);
  expect(lacksViewCapability(contributor, "my-work")).toBe(false);
  expect(lacksViewCapability(contributor, "evidence")).toBe(false);
  expect(lacksViewCapability(contributor, "controls")).toBe(true);
  expect(lacksViewCapability(contributor, "overview")).toBe(true);

  const approverOnly = member([{ capability: "approval", reach: "workspace" }]);
  expect(lacksViewCapability(approverOnly, "my-work")).toBe(false);
  expect(lacksViewCapability(approverOnly, "policies")).toBe(false);
  expect(lacksViewCapability(approverOnly, "vendors")).toBe(false);
  expect(lacksViewCapability(approverOnly, "evidence")).toBe(false);
  expect(lacksViewCapability(approverOnly, "risk-register")).toBe(false);
  expect(lacksViewCapability(approverOnly, "overview")).toBe(true);
  expect(lacksViewCapability(approverOnly, "controls")).toBe(true);
  expect(lacksViewCapability(approverOnly, "members")).toBe(true);
  expect(lacksViewCapability(approverOnly, "connectors")).toBe(true);
  expect(reachesSection(approverOnly, "reviewPolicy")).toBe(true);
  expect(reachesSection(approverOnly, "publishPolicy")).toBe(true);
  expect(reachesSection(approverOnly, "approveVendor")).toBe(true);
  expect(reachesSection(approverOnly, "decideException")).toBe(true);
  expect(reachesSection(approverOnly, "decideRiskAcceptance")).toBe(true);
  expect(reachesSection(approverOnly, "managePolicies")).toBe(false);
  expect(reachesSection(approverOnly, "manageVendors")).toBe(false);
  expect(reachesSection(approverOnly, "manageRisks")).toBe(false);
  expect(reachesSection(approverOnly, "remediationTasks")).toBe(false);

  const manager = member([
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ]);
  for (const view of Object.keys(viewRequirements) as (keyof typeof viewRequirements)[]) {
    expect(lacksViewCapability(manager, view), view).toBe(false);
  }
  expect(meets(manager, CREATE_CONTROL_REQUIRES)).toBe(true);
  expect(meets(manager, READ_VENDOR_CATALOG_REQUIRES)).toBe(true);
  // Test settings are their own capability: managing the workspace does not change them.
  expect(meets(manager, sectionRequirements.changeTestSettings.requires)).toBe(false);
  expect(meets(controlOwner, sectionRequirements.changeTestSettings.requires)).toBe(false);
  expect(meets(member([{ capability: "test_settings", reach: "workspace" }]), sectionRequirements.changeTestSettings.requires)).toBe(true);
  // Whoever may change a test's settings may open the tests.
  expect(lacksViewCapability(member([{ capability: "test_settings", reach: "workspace" }]), "tests")).toBe(false);
  expect(lacksViewCapability(member([
    { capability: "workspace_administration", reach: "workspace" }, { capability: "test_settings", reach: "workspace" },
  ]), "tests")).toBe(false);
  expect(lacksViewCapability(member([{ capability: "workspace_administration", reach: "workspace" }]), "tests")).toBe(true);
  expect(changesControl(manager, { ownerMemberId: "priya" })).toBe(true);
  // Conjunction requirements (" & ") need every joined capability at its stated reach.
  const pureAdmin = member([{ capability: "workspace_administration", reach: "workspace" }]);
  const adminContributor = member([
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "contribution", reach: "assigned_work" },
  ]);
  const adminOwner = member([
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "contribution", reach: "own_controls" },
  ]);
  expect(meets(pureAdmin, sectionRequirements.uploadTokenControls.requires)).toBe(false);
  expect(meets(pureAdmin, sectionRequirements.uploadTokenEvidenceRequests.requires)).toBe(false);
  expect(meets(adminContributor, sectionRequirements.uploadTokenControls.requires)).toBe(false);
  expect(meets(adminContributor, sectionRequirements.uploadTokenEvidenceRequests.requires)).toBe(true);
  expect(meets(adminOwner, sectionRequirements.uploadTokenControls.requires)).toBe(true);
  expect(meets(adminOwner, sectionRequirements.uploadTokenEvidenceRequests.requires)).toBe(true);

  // Evidence retention & legal hold separation of duties (IAN-75).
  expect(lacksViewCapability(controlOwner, "evidence-retention")).toBe(true);
  expect(lacksViewCapability(contributor, "evidence-retention")).toBe(true);
  expect(lacksViewCapability(manager, "evidence-retention")).toBe(false);
  expect(meets(manager, sectionRequirements.configureRetention.requires)).toBe(false);
  expect(meets(manager, sectionRequirements.manageLegalHolds.requires)).toBe(false);

  const privacyOperator = member([{ capability: "privacy", reach: "workspace" }]);
  expect(lacksViewCapability(privacyOperator, "evidence-retention")).toBe(false);
  expect(meets(privacyOperator, sectionRequirements.configureRetention.requires)).toBe(true);
  expect(meets(privacyOperator, sectionRequirements.runRetention.requires)).toBe(true);
  expect(meets(privacyOperator, sectionRequirements.manageLegalHolds.requires)).toBe(false);
  expect(meets(privacyOperator, sectionRequirements.releaseLegalHold.requires)).toBe(false);

  const legalHoldAdmin = member([{ capability: "legal_hold", reach: "workspace" }]);
  expect(lacksViewCapability(legalHoldAdmin, "evidence-retention")).toBe(false);
  expect(meets(legalHoldAdmin, sectionRequirements.manageLegalHolds.requires)).toBe(true);
  expect(meets(legalHoldAdmin, sectionRequirements.releaseLegalHold.requires)).toBe(true);
  expect(meets(legalHoldAdmin, sectionRequirements.configureRetention.requires)).toBe(false);
  expect(meets(legalHoldAdmin, sectionRequirements.runRetention.requires)).toBe(false);
});

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "omar", role: "operator", presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};
const ownControl: Control = {
  id: "12", title: "Review privileged access", objective: "Review who holds administrator access.",
  scope: "Production accounts", ownerMemberId: "omar", ownerActive: true, owner: person("omar", "Omar Haddad"),
  applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-02-12",
  createdByMemberId: "priya", createdAt: "2026-12-02T12:00:00Z", revision: 1, revisedByMemberId: "priya",
  revisedAt: "2026-12-02T12:00:00Z",
};
const otherControl: Control = {
  ...ownControl, id: "10", title: "Approve production releases", ownerMemberId: "priya", owner: person("priya", "Priya Shah"),
};

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function workspaceNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await navigationToggle(page).click();
    return page.getByRole("dialog", { name: "Navigation", exact: true });
  }
  return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
}

test("a control owner changes only their own controls and sees no workspace administration", async ({ page }) => {
  await signedInAs(page, controlOwner);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: controlOwner, controls: [ownControl, otherControl], nextBefore: null } }));
  const noFindings = {
    passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false,
  };
  const schedule = { intervalMonths: null, dueOn: "2027-02-12", state: null, revision: 1, intervalMonthsMax: 1200 };
  for (const control of [ownControl, otherControl]) {
    await page.route(`**/api/controls/${control.id}/revisions*`, (route) =>
      route.fulfill({ json: { access: controlOwner, revisions: [control], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/reviews*`, (route) =>
      route.fulfill({ json: { access: controlOwner, schedule, reviews: [], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/evidence-items*`, (route) =>
      route.fulfill({ json: { access: controlOwner, items: [], nextAfter: null } }));
    await page.route(`**/api/controls/${control.id}/evidence-items/library-changes*`, (route) =>
      route.fulfill({ json: { access: controlOwner, version: 1, changes: [] } }));
    await page.route(`**/api/controls/${control.id}/evidence-links*`, (route) =>
      route.fulfill({ json: { access: controlOwner, links: [], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/manual-evidence*`, (route) =>
      route.fulfill({ json: { access: controlOwner, evidence: [], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/evidence-requests*`, (route) =>
      route.fulfill({ json: { access: controlOwner, requests: [], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/prowler-evidence*`, (route) =>
      route.fulfill({ json: { access: controlOwner, evidence: [], configuredAccountId: null, nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/document-pins*`, (route) =>
      route.fulfill({ json: { access: controlOwner, pins: [], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/tests`, (route) =>
      route.fulfill({ json: { access: controlOwner, tests: [], testsWithoutResult: 0, health: controlHealth("never_provided") } }));
    await page.route(`**/api/controls/${control.id}/policies*`, (route) =>
      route.fulfill({ json: { access: controlOwner, links: [], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/prowler-findings*`, (route) =>
      route.fulfill({ json: { access: controlOwner, controlId: control.id, catalogRuleIds: [], summary: noFindings, scopeAssessments: [], findings: [], nextAfter: null } }));
    await page.route(`**/api/comments?recordKind=control&recordId=${control.id}`, (route) =>
      route.fulfill({ json: {
        access: controlOwner, record: { kind: "control", id: control.id, title: control.title, controlId: control.id },
        total: 0, openThreads: 0, threads: [], nextBefore: null, mentionable: [], canComment: true, fileLimits: null,
      } }));
  }
  await page.route("**/api/comments/open-threads*", (route) =>
    route.fulfill({ json: { access: controlOwner, recordKind: "control", records: [] } }));
  await page.route("**/api/workspace/brand", (route) => route.fulfill({ json: { website: null, logo: null } }));

  await page.goto("/?view=controls");
  await expect(page.getByRole("link", { name: otherControl.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "New control", exact: true })).toHaveCount(0);

  const isNarrow = (page.viewportSize()?.width ?? 1440) < 640;
  await page.getByRole("link", { name: otherControl.title }).click();
  if (isNarrow) {
    await expect(page.getByRole("heading", { level: 1, name: otherControl.title })).toBeVisible();
    await expect(page.getByRole("tab", { name: "History", exact: true })).toBeVisible();
    await page.getByRole("tab", { name: "Details", exact: true }).click();
  } else {
    const otherPeek = page.getByRole("dialog", { name: otherControl.title, exact: true });
    await expect(otherPeek.getByRole("button", { name: `Actions for ${otherControl.title}`, exact: true })).toHaveCount(0);
    // They read its reviews on the record page, and record none and set no interval.
    await otherPeek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page.getByRole("tab", { name: "History", exact: true })).toBeVisible();
    await page.getByRole("tab", { name: "Details", exact: true }).click();
  }
  await expect(page.getByRole("heading", { level: 1, name: otherControl.title })).toBeVisible();
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(page.getByRole("button", { name: "Edit control", exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Reviews", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record review", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More control actions", exact: true })).toHaveCount(0);

  await page.goto("/?view=controls");
  await page.getByRole("link", { name: ownControl.title }).click();
  if (isNarrow) {
    await expect(page.getByRole("heading", { level: 1, name: ownControl.title })).toBeVisible();
    await page.getByRole("tab", { name: "Details", exact: true }).click();
  } else {
    const ownPeek = page.getByRole("dialog", { name: ownControl.title, exact: true });
    await ownPeek.getByRole("button", { name: `Actions for ${ownControl.title}`, exact: true }).click();
    await expect(page.getByRole("menuitem", { name: "Edit control", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await ownPeek.getByRole("link", { name: "Open full record", exact: true }).click();
    await page.getByRole("tab", { name: "Details", exact: true }).click();
  }
  await expect(page.getByRole("heading", { level: 1, name: ownControl.title })).toBeVisible();
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(page.getByRole("button", { name: "Edit control", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record review", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "More control actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Change review interval", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  const navigation = await workspaceNavigation(page);
  const pages = await readRailPages(navigation);
  // Every member outside the demo workspace reaches Settings for their own AI assistants.
  for (const visible of ["Home", "Controls", "Risks", "Access reviews", "Settings"]) expect(pages, visible).toContain(visible);
  await expect(await railLink(navigation, "Connectors")).toHaveAttribute("href", "/connectors/prowler-scans");
  for (const hidden of ["Frameworks", "GitHub connection"]) expect(pages, hidden).not.toContain(hidden);
});
