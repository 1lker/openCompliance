import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import { sameSession } from "../src/auditor-review/selectors";
import type { EvidenceRequest } from "../src/controls/evidenceRequestTransport";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import {
  canConfigureEvidenceClass,
  canReadEvidenceClass,
  canRunRetentionScope,
  EVIDENCE_CLASS_READ_REQUIRES,
  readableEvidenceClasses,
} from "../src/evidence-retention/classScope";
import {
  ADOPT_STARTER_CONTROLS_REQUIRES, CHANGE_CONTROL_REQUIRES, changesControl, CREATE_CONTROL_REQUIRES,
  DPIA_APPROVAL_REQUIRES, lacksViewCapability, MANAGE_ACCESS_REVIEWS_REQUIRES, MANAGE_CONTROL_REQUIRES, meets, reachesSection,
  READ_VENDOR_CATALOG_REQUIRES, sectionRequirements, viewRequirements,
} from "../src/workspace-session/capabilities";
import { routeChecks } from "./support/checkRoutes";
import { routeGitHubPage } from "./support/githubPage";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { mockNotificationChoices } from "./support/notificationChoices";
import { notifications } from "./support/toast";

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
    ["heroku", "/api/connectors/heroku"],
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
  expect(EVIDENCE_CLASS_READ_REQUIRES.uploaded_documents).toBe(contractRequirement("GET /api/documents"));
  expect(EVIDENCE_CLASS_READ_REQUIRES.people_records).toBe(contractRequirement("GET /api/members"));
  expect(EVIDENCE_CLASS_READ_REQUIRES.activity_log).toBe(contractRequirement("GET /api/workspace/activity"));
});

test("retention class read-scope helpers follow the API capability matrix", () => {
  const complianceManagerOnly = member([
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
  ]);
  expect(readableEvidenceClasses(complianceManagerOnly)).toEqual(["connector_receipts", "uploaded_documents"]);
  expect(canConfigureEvidenceClass(complianceManagerOnly, true, "connector_receipts")).toBe(true);
  expect(canConfigureEvidenceClass(complianceManagerOnly, true, "uploaded_documents")).toBe(true);
  expect(canConfigureEvidenceClass(complianceManagerOnly, true, "people_records")).toBe(false);
  expect(canConfigureEvidenceClass(complianceManagerOnly, true, "activity_log")).toBe(false);
  expect(canRunRetentionScope(complianceManagerOnly, true, "all")).toBe(false);
  expect(canRunRetentionScope(complianceManagerOnly, true, "connector_receipts")).toBe(true);
  expect(canRunRetentionScope(complianceManagerOnly, true, "uploaded_documents")).toBe(true);
  expect(canRunRetentionScope(complianceManagerOnly, true, "people_records")).toBe(false);
  expect(canRunRetentionScope(complianceManagerOnly, true, "activity_log")).toBe(false);

  const adminAndManager = member([
    ...complianceManagerOnly.capabilities!,
    { capability: "workspace_administration", reach: "workspace" },
  ]);
  expect(readableEvidenceClasses(adminAndManager)).toEqual([
    "connector_receipts",
    "uploaded_documents",
    "people_records",
    "activity_log",
  ]);
  expect(canRunRetentionScope(adminAndManager, true, "all")).toBe(true);

  const adminOnly = member([
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ]);
  expect(readableEvidenceClasses(adminOnly)).toEqual(["people_records", "activity_log"]);
  expect(canConfigureEvidenceClass(adminOnly, false, "people_records")).toBe(false);
  expect(canRunRetentionScope(adminOnly, false, "activity_log")).toBe(false);

  const contributorOnly = member([{ capability: "contribution", reach: "assigned_work" }]);
  expect(readableEvidenceClasses(contributorOnly)).toEqual([]);

  const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "rev", role: "reviewer" };
  expect(canReadEvidenceClass(reviewer, "connector_receipts")).toBe(false);
  expect(readableEvidenceClasses(reviewer)).toEqual([]);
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
  expect(lacksViewCapability(controlOwner, "heroku")).toBe(true);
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
const contributor: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "cara", role: "operator", presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};
const approverPreset: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "alex", role: "operator", presets: ["approver"],
  capabilities: [{ capability: "approval", reach: "workspace" }],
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

test("a control owner changes only their own controls and sees no workspace administration", { tag: "@narrow" }, async ({ page }) => {
  await signedInAs(page, controlOwner);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: controlOwner, controls: [ownControl, otherControl], nextBefore: null } }));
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
  }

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
  await expect(navigation.getByRole("link", { name: "Home", exact: true })).toBeVisible();
  await expect(navigation.getByRole("link", { name: "Controls" })).toBeVisible();
  await expect(navigation.getByRole("link", { name: "Risks", exact: true })).toBeVisible();
  await expect(navigation.getByRole("link", { name: "Connectors", exact: true })).toHaveAttribute("href", "/connectors/prowler-scans");
  await expect(navigation.getByRole("link", { name: "Access reviews", exact: true })).toBeVisible();
  // Every member outside the demo workspace reaches Settings for their own AI assistants.
  await expect(navigation.getByRole("link", { name: "Settings", exact: true })).toBeVisible();
  for (const hidden of ["Frameworks", "GitHub connection"]) {
    await expect(navigation.getByRole("link", { name: hidden, exact: true }), hidden).toHaveCount(0);
  }
});

test("a contributor who opens a view beyond their work is sent to their work list", async ({ page }) => {
  await signedInAs(page, contributor);
  await page.goto("/members");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
  const navigation = await workspaceNavigation(page);
  await expect(navigation.getByRole("link", { name: "My work" })).toBeVisible();
  // The checks their tasks name are theirs to open in full.
  await expect(navigation.getByRole("link", { name: "Evidence", exact: true })).toBeVisible();
  await expect(navigation.getByRole("link", { name: "Controls", exact: true })).toHaveCount(0);
});

test("every section a view shows hides by the capability its route requires in the contract", () => {
  for (const [section, requirement] of Object.entries(sectionRequirements)) {
    expect(contractRequirement(requirement.route), `${section}: ${requirement.route}`).toBe(requirement.requires);
  }
});

const administrator: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "ada", role: "operator", presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }, { capability: "test_settings", reach: "workspace" }],
};
const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "mia", role: "operator", presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};
const emptyGroup = { total: 0, items: [], nextCursor: null };
const refusal = { status: 403, json: { error: "role_not_allowed" } };

/** The kinds of work the API asks each of these members for, by their presets. */
const askedOf: Record<string, string[]> = {
  alex: ["exception_decision", "policy_approval", "risk_acceptance_decision", "risk_owner_acceptance"],
  cara: ["evidence_request", "remediation_task", "risk_owner_acceptance"],
  ada: ["risk_owner_acceptance", "connector_attention"],
  omar: ["control_review", "evidence_request", "remediation_task", "risk_owner_acceptance"],
  mia: [
    "control_review", "evidence_request", "remediation_task", "expired_exception", "vendor_review", "vendor_certificate",
    "failed_check", "insufficient_evidence", "policy_approval", "control_owner", "risk_owner", "risk_owner_acceptance",
  ],
};

function workQueue(access: WorkspaceAccess) {
  return {
    access, asOf: "2026-12-03T09:15:00Z", dueSoonDays: 7, asked: askedOf[access.memberId] ?? [],
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
  };
}

/** Answers each route with a refusal and records every call, so a test sees what a screen read. */
async function refuseAndRecord(page: Page, routes: RegExp[]) {
  const called: string[] = [];
  for (const pattern of routes) {
    await page.route(pattern, (route) => {
      called.push(`${route.request().method()} ${new URL(route.request().url()).pathname}`);
      return route.fulfill(refusal);
    });
  }
  return called;
}

for (const access of [administrator]) {
  test(`a member without Overview (${access.presets?.join(", ")}) keeps their session on Evidence`, async ({ page }) => {
    await signedInAs(page, access);
    const called = await refuseAndRecord(page, [/\/api\/overview(?:\?|$)/, /\/api\/check-summaries(?:\?|$)/]);
    await page.goto("/evidence");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
    const navigation = await workspaceNavigation(page);
    await expect(navigation.getByRole("link", { name: "My work" })).toBeVisible();
    expect(called).toEqual([]);
  });
}

for (const access of [contributor, administrator, approverPreset]) {
  test(`a member without Overview (${access.presets?.join(", ")}) who opens the home path or Overview starts on their work`, { tag: "@narrow" }, async ({ page }) => {
    await signedInAs(page, access);
    await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(access) }));
    const called = await refuseAndRecord(page, [/\/api\/overview(?:\?|$)/, /\/api\/check-summaries(?:\?|$)/]);
    for (const path of ["/", "/overview"]) {
      await page.goto(path);
      await expect(page, path).toHaveURL(/\/my-work$/);
      await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
      const navigation = await workspaceNavigation(page);
      await expect(navigation.getByRole("link", { name: "Home", exact: true })).toHaveCount(0);
      if ((page.viewportSize()?.width ?? 1440) < 1024) await page.keyboard.press("Escape");
    }
    expect(called).toEqual([]);
  });
}

test("a contributor does their assigned task in place: reads its check, uploads the fix document and records the fix, which waits for verification", async ({ page }) => {
  const task = {
    kind: "remediation_task", primaryAction: "open_check", id: "41", parentId: null, revision: null, checkId: "chk-failed-101",
    evidenceRevisionDigest: null, title: "Enable branch protection on the payments repository", detail: null, dueOn: null,
    waitingSince: null, count: 1,
  };
  const assigned = {
    id: task.id, title: task.title, sourceKind: "review_disposition", status: "open", checkId: task.checkId,
    owner: person("cara", "Cara Diaz"), dueOn: null, fixDocument: null,
    checkDetail: {
      result: "failed", description: "Every merge to the main branch needs an approving review.",
      observations: [{ label: "northwind/payments", detail: "The main branch accepts merges without a review.", recordedAt: "2026-12-01T08:59:00Z" }],
    },
  };
  const queue = workQueue(contributor);
  let fixed = false;
  await signedInAs(page, contributor);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: fixed ? queue : {
    ...queue, groups: { ...queue.groups, noDate: { total: 1, items: [task], nextCursor: null } } } }));
  await page.route(/\/api\/remediations\/41(?:\?|$)/, (route) => route.fulfill({ json: assigned }));
  const uploads: URLSearchParams[] = [];
  await page.route(/\/api\/remediations\/41\/documents\?/, (route) => {
    uploads.push(new URL(route.request().url()).searchParams);
    return route.fulfill({ status: 201, json: { document: { id: "81" }, version: { version: 1 } } });
  });
  const fixes: unknown[] = [];
  await page.route("**/api/remediations/41/fix", (route) => {
    fixes.push(route.request().postDataJSON());
    fixed = true;
    return route.fulfill({ json: {
      ...assigned, status: "fixed", fixDocument: { id: "81", version: 1, title: "Branch protection settings" },
      fixedAt: new Date().toISOString(), fixedBy: assigned.owner,
    } });
  });
  const verifies: string[] = [];
  await page.route("**/api/remediations/41/verify", (route) => {
    verifies.push(route.request().method());
    return route.fulfill(refusal);
  });
  const called = await refuseAndRecord(page, [/\/api\/overview(?:\?|$)/, /\/api\/check-summaries(?:\?|$)/, /\/api\/checks\//]);

  await page.goto("/my-work");
  // The row opens the task in place; the drawer is where the full check is linked.
  const openTask = page.getByRole("link", { name: task.title, exact: true });
  await expect(openTask).toBeVisible();
  await expect(page.getByRole("link", { name: "Open check" })).toHaveCount(0);
  await openTask.click();
  const drawer = page.getByRole("dialog", { name: task.title });
  await expect(drawer.getByRole("link", { name: "Open check", exact: true })).toHaveAttribute("href", "/evidence?check=chk-failed-101");
  await expect(drawer.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
  await expect(drawer.getByText("Failed", { exact: true })).toBeVisible();
  await expect(drawer.getByText(assigned.checkDetail.observations[0]!.detail)).toBeVisible();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "branch-protection.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 settings"),
  });
  await drawer.getByLabel("Document title").fill("Branch protection settings");
  await drawer.getByRole("button", { name: "Record fix", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("Fix recorded.");
  await expect(page.getByRole("link", { name: task.title, exact: true })).toHaveCount(0);
  expect(uploads.map((params) => [params.get("title"), params.get("fileName"), params.get("classification")])).toEqual([
    ["Branch protection settings", "branch-protection.pdf", "internal"],
  ]);
  expect(fixes).toEqual([{ workspaceId: "northwind", memberId: "cara", documentId: "81", documentVersion: 1 }]);
  expect(verifies).toEqual([]);
  expect(called).toEqual([]);
});

for (const access of [contributor, controlOwner]) {
  test(`an assignee (${access.presets?.join(", ")}) whose fix is recorded sees who recorded it and is offered nothing more`, async ({ page }) => {
    const { item, assigned } = checkTask("44");
    const assignee = person(access.memberId, access.memberId === "cara" ? "Cara Diaz" : "Omar Haddad");
    const fixedAt = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    await signedInAs(page, access);
    await queueOf(page, access, item);
    await page.route(/\/api\/remediations\/44(?:\?|$)/, (route) => route.fulfill({ json: {
      ...assigned, owner: assignee, status: "fixed", fixedAt, fixedBy: assignee,
      fixDocument: { id: "81", version: 1, title: "Branch protection settings" },
    } }));
    const called = await refuseAndRecord(page, [/\/api\/remediations\/44\/(?:verify|fix|documents)/]);

    await page.goto("/my-work");
    await page.getByRole("link", { name: item.title, exact: true }).click();
    const drawer = page.getByRole("dialog", { name: item.title });
    await expect(drawer.getByText(assignee.displayName, { exact: true })).toBeVisible();
    await expect(drawer.locator(`time[datetime="${fixedAt}"]`)).toBeVisible();
    await expect(drawer.getByText("Branch protection settings", { exact: true })).toBeVisible();
    await expect(drawer.getByRole("button", { name: "Record fix", exact: true })).toHaveCount(0);
    await expect(drawer.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);
    await expect(drawer.locator('input[type="file"]')).toHaveCount(0);
    expect(called).toEqual([]);
  });
}

/** A failing check's task assigned to Cara, queued under no date, and the task as its drawer reads it. */
function checkTask(id: string) {
  const item = {
    kind: "remediation_task", primaryAction: "open_check", id, parentId: null, revision: null, checkId: "chk-failed-101",
    evidenceRevisionDigest: null, title: "Enable branch protection on the payments repository", detail: null, dueOn: null,
    waitingSince: null, count: 1,
  };
  const assigned = {
    id, title: item.title, sourceKind: "review_disposition", status: "open", checkId: item.checkId,
    owner: person("cara", "Cara Diaz"), dueOn: null, fixDocument: null,
    checkDetail: {
      result: "failed", description: "Every merge to the main branch needs an approving review.",
      observations: [{ label: "northwind/payments", detail: "The main branch accepts merges without a review.", recordedAt: "2026-12-01T08:59:00Z" }],
    },
  };
  return { item, assigned };
}

async function queueOf(page: Page, access: WorkspaceAccess, item: object) {
  const queue = workQueue(access);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: {
    ...queue, groups: { ...queue.groups, noDate: { total: 1, items: [item], nextCursor: null } } } }));
}

async function chooseFixDocument(drawer: Locator) {
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "branch-protection.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 settings"),
  });
  await drawer.getByLabel("Document title").fill("Branch protection settings");
  await drawer.getByRole("button", { name: "Record fix", exact: true }).click();
}

test("a task reassigned while its assignee records the fix keeps their session and says it moved", async ({ page }) => {
  const { item, assigned } = checkTask("42");
  await signedInAs(page, contributor);
  await queueOf(page, contributor, item);
  await page.route(/\/api\/remediations\/42(?:\?|$)/, (route) => route.fulfill({ json: assigned }));
  // The API answers another member's task as not found, as it does another member's evidence request.
  await page.route(/\/api\/remediations\/42\/documents\?/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/my-work");
  await page.getByRole("link", { name: item.title, exact: true }).click();
  const drawer = page.getByRole("dialog", { name: item.title });
  await chooseFixDocument(drawer);
  await expect(page.getByRole("dialog", { name: "Remediation task" }).getByRole("alert")).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Remediation task" }).getByRole("button", { name: "Record fix" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: /access unavailable/ })).toHaveCount(0);
  // The footer's Close, after the header's close button.
  await page.getByRole("dialog", { name: "Remediation task" }).getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
});

test("a task closed by someone else while its assignee records the fix can still be closed", async ({ page }) => {
  const { item, assigned } = checkTask("43");
  let closed = false;
  await signedInAs(page, contributor);
  await queueOf(page, contributor, item);
  await page.route(/\/api\/remediations\/43(?:\?|$)/, (route) => route.fulfill({ json: closed
    ? { ...assigned, status: "verified", fixDocument: { id: "90", version: 1, title: "Settings export", uploadedThrough: "Fix uploader" } }
    : assigned }));
  await page.route(/\/api\/remediations\/43\/documents\?/, (route) => {
    closed = true;
    return route.fulfill({ status: 409, json: { error: "remediation_conflict" } });
  });

  await page.goto("/my-work");
  await page.getByRole("link", { name: item.title, exact: true }).click();
  const drawer = page.getByRole("dialog", { name: item.title });
  await chooseFixDocument(drawer);
  await expect(drawer.getByText("Verified", { exact: true })).toBeVisible();
  await expect(drawer).toContainText("Fix uploader");
  await expect(drawer.getByRole("button", { name: "Record fix", exact: true })).toHaveCount(0);
  // The footer's Close, after the header's close button.
  const close = drawer.getByRole("button", { name: "Close", exact: true }).last();
  await expect(close).toBeEnabled();
  await close.click();
  await expect(drawer).toHaveCount(0);
});

test("a control owner does an external finding's task in place, since they cannot open findings", async ({ page }) => {
  const item = {
    kind: "remediation_task", primaryAction: "open_check", id: "52", parentId: null, revision: null, checkId: null,
    evidenceRevisionDigest: null, title: "Rotate the exposed deploy key", detail: null, dueOn: null, waitingSince: null, count: 1,
  };
  await signedInAs(page, controlOwner);
  await queueOf(page, controlOwner, item);
  await page.route(/\/api\/remediations\/52(?:\?|$)/, (route) => route.fulfill({ json: {
    id: "52", title: item.title, sourceKind: "external_finding", status: "open", owner: person("omar", "Omar Haddad"), dueOn: null,
    fixDocument: null, checkDetail: null,
  } }));

  await page.goto("/my-work");
  await expect(page.getByRole("link", { name: "Open check" })).toHaveCount(0);
  await page.getByRole("link", { name: item.title, exact: true }).click();
  const drawer = page.getByRole("dialog", { name: item.title });
  await expect(drawer.getByRole("button", { name: "Record fix", exact: true })).toBeVisible();
});

test("a contributor who signs in with a code at the start page lands on their work", async ({ page }) => {
  let signedIn = false;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    if (route.request().method() === "POST") {
      signedIn = true;
      return route.fulfill({ status: 204 });
    }
    return signedIn ? route.fulfill({ json: contributor }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(contributor) }));
  const called = await refuseAndRecord(page, [/\/api\/overview(?:\?|$)/]);

  await page.goto("/");
  await page.getByLabel("Sign-in link or code").fill("one-time-code-for-cara");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/my-work$/);
  await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
  expect(called).toEqual([]);
});

test("My work's header offers no Program overview link to any member, since Home is one rail item away", async ({ page }) => {
  for (const access of [contributor, administrator, complianceManager]) {
    await page.unrouteAll();
    await signedInAs(page, access);
    await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(access) }));
    await page.goto("/my-work");
    await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
    await expect(page.getByRole("link", { name: "Program overview" }), access.memberId).toHaveCount(0);
  }
});

const managementReads = [
  /\/api\/framework-packs(?:\?|$)/, /\/api\/workspace\/readiness\/evidence-requests(?:\?|$)/,
  /\/api\/program\/scope(?:\?|$)/, /\/api\/workspace\/readiness\/control-evidence(?:\?|$)/,
  /\/api\/remediations\/github(?:\?|$)/, /\/api\/workspace\/setup-checklist(?:\?|$)/,
];
const githubReads = [/\/api\/connectors\/github\/coverage(?:\?|$)/, /\/api\/connectors\/github\/schedule(?:\?|$)/];

for (const { access, refused, read } of [
  { access: controlOwner, refused: [...managementReads, ...githubReads], read: [] },
  { access: complianceManager, refused: [], read: githubReads },
]) {
  test(`Home reads only what a ${access.presets?.join(", ")} may read`, async ({ page }) => {
    await signedInAs(page, access);
    await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(access) }));
    await page.route(/\/api\/overview(?:\?|$)/, (route) => route.fulfill({ json: {
      access, total: 1, passed: 1, failed: 0, insufficientEvidence: 0, tenantCount: 0, repositoryCount: 1,
      latestCheckedAt: "2026-12-03T09:00:00Z",
      recentChecks: [{ id: "chk-1", title: "Change approval", repository: "northwind/payments", checkedAt: "2026-12-03T09:00:00Z", status: "passed" }],
    } }));
    const called = await refuseAndRecord(page, refused);
    const answered: string[] = [];
    for (const pattern of read) {
      await page.route(pattern, (route) => {
        answered.push(`${route.request().method()} ${new URL(route.request().url()).pathname}`);
        return route.fulfill({ status: 404, json: { error: "not_found" } });
      });
    }
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Coverage", exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: /access unavailable/ })).toHaveCount(0);
    await expect.poll(() => [...new Set(answered)].sort()).toEqual(read.length === 0 ? [] : [
      "GET /api/connectors/github/coverage", "GET /api/connectors/github/schedule",
    ]);
    expect(called).toEqual([]);
  });
}

test("Home offers no connector setup to a control owner, who cannot open Connectors", async ({ page }) => {
  await signedInAs(page, controlOwner);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(controlOwner) }));
  await page.route(/\/api\/overview(?:\?|$)/, (route) => route.fulfill({ json: {
    access: controlOwner, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, tenantCount: 0, repositoryCount: 0,
    latestCheckedAt: null, recentChecks: [],
  } }));
  const called = await refuseAndRecord(page, [...managementReads, ...githubReads]);
  await page.goto("/");
  await expect(page.getByText("No checks recorded yet")).toBeVisible();
  await expect(page.getByRole("link", { name: "Set up a connector", exact: true })).toHaveCount(0);
  expect(called).toEqual([]);
});

/** GitHub connected, its schedule on, and a run that stopped at the source's window, as Home reads them. */
async function githubConnected(page: Page, access: WorkspaceAccess) {
  const scope = { workspaceId: access.workspaceId, memberId: access.memberId };
  await page.route(/\/api\/connectors\/github\/schedule(?:\?|$)/, (route) => route.fulfill({ json: {
    ...scope, configured: true, requiresScopeRefresh: false,
    schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-04T09:00:00Z" }, coverage: null,
    runs: [{
      id: "run-3", dueAt: "2026-12-03T01:00:00Z", observedAt: "2026-12-03T01:00:20Z", windowFrom: "2026-12-02T01:00:00Z",
      windowUntil: "2026-12-03T01:00:00Z", ruleVersion: "github.change-approval@1", result: "insufficient_evidence",
      complete: false, reason: "source_window_limit", checkIds: [], sourceScope: { installationId: "1", repositoryId: "102" },
    }],
    nextBefore: null,
  } }));
  await page.route(/\/api\/connectors\/github\/coverage(?:\?|$)/, (route) => route.fulfill({ json: {
    ...scope, configured: true, repository: "northwind/payments-api", scopeStatus: "recorded",
    lastVerifiedAt: "2026-11-20T09:00:00Z", asOf: "2026-12-03T09:00:00Z",
    coverage: { checkpoint: "2026-12-03T08:00:00Z", lastWindow: {
      from: "2026-12-02T09:00:00Z", until: "2026-12-03T09:00:00Z", recordedAt: "2026-12-03T09:00:20Z", complete: true, reason: null,
      captured: 4,
    } },
    cadence: { intervalHours: 24, nextDueAt: "2026-12-04T09:00:00Z" }, freshness: "current",
  } }));
}

const managerAndAdministrator: WorkspaceAccess = {
  ...complianceManager, presets: ["administrator", "compliance_manager"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }, ...complianceManager.capabilities!],
};

test("Home shows GitHub's schedule to a compliance_manager with none of its administration", async ({ page }) => {
  const access = complianceManager;
  await signedInAs(page, access);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(access) }));
  await page.route(/\/api\/overview(?:\?|$)/, (route) => route.fulfill({ json: {
    access, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, tenantCount: 0, repositoryCount: 1,
    latestCheckedAt: null, recentChecks: [],
  } }));
  await githubConnected(page, access);
  await page.goto("/");
  const schedule = page.getByRole("region", { name: "GitHub schedule" });
  await expect(schedule.getByRole("heading", { name: "Run history" })).toBeVisible();
  const coverage = page.getByRole("region", { name: "Recorded GitHub coverage" });
  await expect(coverage.getByRole("heading", { name: "Recorded GitHub coverage" })).toBeVisible();
  await expect(schedule.getByRole("button", { name: "Edit schedule" })).toHaveCount(0);
  await expect(schedule.getByRole("button", { name: "Disable schedule" })).toHaveCount(0);
  await expect(schedule.getByRole("button", { name: "Backfill a shorter window" })).toHaveCount(0);
  await expect(coverage.getByRole("link", { name: "GitHub connection", exact: true })).toHaveCount(0);
});

test("GitHub's schedule and coverage are on the GitHub page for a member who administers the workspace, not on Home", async ({ page }) => {
  const access = managerAndAdministrator;
  await signedInAs(page, access);
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: workQueue(access) }));
  await page.route(/\/api\/overview(?:\?|$)/, (route) => route.fulfill({ json: {
    access, total: 1, passed: 1, failed: 0, insufficientEvidence: 0, tenantCount: 0, repositoryCount: 1,
    latestCheckedAt: "2026-12-03T09:00:00Z",
    recentChecks: [{ id: "chk-1", title: "Change approval", repository: "northwind/payments", checkedAt: "2026-12-03T09:00:00Z", status: "passed" }],
  } }));
  await routeGitHubPage(page, () => ({ workspaceId: access.workspaceId, memberId: access.memberId }));
  await githubConnected(page, access);
  const homeReads: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (githubReads.some((pattern) => pattern.test(pathname))) homeReads.push(pathname);
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Coverage", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "GitHub schedule" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Recorded GitHub coverage" })).toHaveCount(0);
  expect(homeReads).toEqual([]);

  await page.goto("/github");
  // The schedule is a fact with its actions beside it; its runs are their own region.
  const facts = page.getByRole("region", { name: "Connection", exact: true });
  const history = page.getByRole("region", { name: "Run history", exact: true });
  await expect(history.getByRole("heading", { name: "Run history" })).toBeVisible();
  const coverage = page.getByRole("region", { name: "Recorded GitHub coverage" });
  await expect(coverage.getByRole("heading", { name: "Recorded GitHub coverage" })).toBeVisible();
  await expect(facts.getByRole("button", { name: "Edit schedule" })).toHaveCount(1);
  await expect(facts.getByRole("button", { name: "Disable schedule" })).toHaveCount(1);
  await expect(history.getByRole("button", { name: "Backfill a shorter window" })).toHaveCount(1);
  await expect(page.getByRole("region", { name: "GitHub schedule" })).toHaveCount(0);
  // The coverage region is on the GitHub page, so it names no link back to it.
  await expect(coverage.getByRole("link", { name: "GitHub connection", exact: true })).toHaveCount(0);
  await expect(coverage.getByRole("link", { name: "Run history", exact: true })).toHaveCount(1);
});

test("a control owner opens checks without reading follow-up drafts or GitHub remediation", async ({ page }) => {
  const insufficient = {
    id: "deploy-approval", title: "Production deploy approval", description: "Every production deploy has a recorded approval.",
    repository: "northwind/payments-api", checkedAt: "2026-12-01T09:00:00Z", status: "insufficient_evidence",
    rule: "A named approver signs off before each production deploy.",
    observations: [{ id: "deploy-run-812", label: "Deploy run 812", detail: "Run 812 deployed without a linked approval.",
      recordedAt: "2026-12-01T08:59:00Z", source: "GitHub Actions" }],
  } as const;
  const failed = { ...insufficient, id: "branch-protection", title: "Main branch protection", status: "failed" } as const;
  const digest = `sha256:${"c".repeat(64)}`;
  await signedInAs(page, controlOwner);
  await routeChecks(page, (route) => route.fulfill({ json: { access: controlOwner, checks: [insufficient, failed] } }));
  await page.route(/\/api\/checks\/[^/]+\/review(?:\?|$)/, (route) => {
    const check = route.request().url().includes(failed.id) ? failed : insufficient;
    return route.fulfill({ json: {
      ...controlOwner, checkId: check.id, evidenceRevisionDigest: digest, evidence: check,
      disposition: "pending_review", currentDisposition: null, dispositionHistory: [], followUps: [],
    } });
  });
  await page.route(/\/api\/checks\/[^/]+\/exceptions(?:\?|$)/, (route) => route.fulfill({ json: {
    access: controlOwner, checkId: route.request().url().includes(failed.id) ? failed.id : insufficient.id,
    evidenceRevisionDigest: digest, eligible: false, exception: null } }));
  const called = await refuseAndRecord(page, [
    /\/api\/checks\/[^/]+\/drafts(?:\?|$)/, /\/api\/remediations\/github(?:\?|$)/, /\/api\/connectors\/github\/schedule(?:\?|$)/,
  ]);
  for (const check of [insufficient, failed]) {
    await page.goto(`/?view=evidence&check=${check.id}`);
    await expect(page.getByRole("heading", { name: check.title }).first(), check.id).toBeVisible();
    await expect(page.getByRole("heading", { name: /access unavailable/ })).toHaveCount(0);
  }
  expect(called).toEqual([]);
});

const changeApproval: components["schemas"]["TestCatalogEntry"] = {
  ruleId: "github.change-approval", title: "Change approval", provider: "github", version: "github.change-approval@1",
  permissions: [], resourceScope: "Merged pull requests.", cadence: { kind: "scheduled", intervalHours: 24 }, requirements: [],
  howToFix: "Connect the source and run the test.",
  versions: [{ version: "github.change-approval@1", checks: "It checks.", passesWhen: "It passes.", failsWhen: "It fails.",
    insufficientWhen: "It cannot read." }],
  connectorHealth: "configured", state: "never_run", scopes: [],
};

test("a control owner reads the test catalogue for their automated control", async ({ page }) => {
  const automated: Control = { ...ownControl, evidenceCadence: "continuous_automated", automatedRule: changeApproval.version };
  await signedInAs(page, controlOwner);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: controlOwner, controls: [automated], nextBefore: null } }));
  await page.route(`**/api/controls/${automated.id}/revisions*`, (route) =>
    route.fulfill({ json: { access: controlOwner, revisions: [automated], nextBefore: null } }));
  await page.route(`**/api/controls/${automated.id}/reviews*`, (route) =>
    route.fulfill({ json: {
      access: controlOwner,
      schedule: { intervalMonths: null, dueOn: automated.nextReviewOn, state: null, revision: 1, intervalMonthsMax: 1200 },
      reviews: [],
      nextBefore: null,
    } }));
  const reads: string[] = [];
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => {
    reads.push(route.request().method());
    return route.fulfill({ json: { access: controlOwner, entries: [changeApproval], unknown: [] } });
  });
  await page.goto("/?view=controls");
  const navigation = await workspaceNavigation(page);
  await expect(navigation.getByRole("link", { name: "Tests", exact: true })).toBeVisible();
  if ((page.viewportSize()?.width ?? 1440) < 1024) await page.keyboard.press("Escape");
  await page.getByRole("link", { name: automated.title }).click();
  const peek = page.getByRole("dialog", { name: automated.title, exact: true });
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(page.getByRole("link", { name: changeApproval.title, exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Edit control", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Edit control" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /access unavailable/ })).toHaveCount(0);
  expect(new Set(reads)).toEqual(new Set(["GET"]));
});

test("a change of presets alone reaches the open tab at its next session read", async ({ page }) => {
  let current: WorkspaceAccess = {
    ...complianceManager, presets: ["administrator", "compliance_manager"],
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }, ...complianceManager.capabilities!],
  };
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: current }));
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({ json: {
    access: current, signInMethod: "accessCode", nextAfter: null, totals: { needsAction: 1, active: 0, deactivated: 0 },
    members: [{ memberId: "mia", displayName: "Mia Chen", contactEmail: null, role: "operator", presets: current.presets,
      deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: null, exampleRoster: false, standing: "needsAction" }],
  } }));
  await page.goto("/members");
  await expect(page.getByRole("table")).toBeVisible();

  current = complianceManager;
  const settingsNav = page.getByRole("navigation", { name: "Settings sections", exact: true });
  await settingsNav.getByRole("link", { name: "Activity log", exact: true }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
});

for (const access of [controlOwner, complianceManager]) {
  test(`a member without workspace administration (${access.presets?.join(", ")}) keeps their session on Setup check and sees only their own notification choices`,
    async ({ page }) => {
      await signedInAs(page, access);
      await mockNotificationChoices(page, () => access);
      const called = await refuseAndRecord(page, [
        /\/api\/workspace\/setup-check(?:\?|$)/,
        /\/api\/notifications(?:\?|$)/,
        /\/api\/notifications\/defaults(?:\?|$)/,
      ]);
      await page.goto("/setup-check");
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
      await page.goto("/notifications");
      await expect(page.getByRole("heading", { name: "Your notifications", exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { name: "Defaults for members", exact: true })).toHaveCount(0);
      await expect(page.getByRole("heading", { name: "Delivery log", exact: true })).toHaveCount(0);
      const navigation = await workspaceNavigation(page);
      await expect(navigation.getByRole("link", { name: "My work" })).toBeVisible();
      expect(called).toEqual([]);
    });
}

test("a view a member may not open offers none of its page actions", async ({ page }) => {
  for (const [access, path] of [[administrator, "/evidence?section=documents"], [controlOwner, "/frameworks"]] as const) {
    await page.unrouteAll();
    await signedInAs(page, access);
    await page.goto(path);
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true }), path).toBeVisible();
    for (const action of ["Upload document", "Import custom pack", "Add starter controls"]) {
      await expect(page.getByRole("button", { name: action, exact: true }), `${path}: ${action}`).toHaveCount(0);
    }
  }
});

test("only program management is offered an exception proposal or a follow-up answer on a check", async ({ page }) => {
  const failed = {
    id: "branch-protection", title: "Main branch protection", description: "Every merge to main needs an approving review.",
    repository: "northwind/payments-api", checkedAt: "2026-12-01T09:00:00Z", status: "failed",
    rule: "An approving review precedes each merge.", observations: [],
  } as const;
  const digest = `sha256:${"e".repeat(64)}`;
  const followUp = {
    id: "3", status: "open", observationId: null, prompt: "Send the branch protection settings for the payments repository.",
    requestedByMemberId: "marta", requestedBy: person("marta", "Marta Ruiz"), requestedAt: "2026-12-01T10:00:00Z",
    evidenceRevisionDigest: digest, responses: [], resolvedByMemberId: null, resolvedBy: null, resolvedAt: null, resolutionNote: null,
  };
  for (const [access, offered] of [[controlOwner, 0], [complianceManager, 1]] as const) {
    await page.unrouteAll();
    await signedInAs(page, access);
    await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [failed] } }));
    await page.route(/\/api\/checks\/[^/]+\/review(?:\?|$)/, (route) => route.fulfill({ json: {
      ...access, checkId: failed.id, evidenceRevisionDigest: digest, evidence: failed,
      disposition: "pending_review", currentDisposition: null, dispositionHistory: [], followUps: [followUp],
    } }));
    await page.route(/\/api\/checks\/[^/]+\/exceptions(?:\?|$)/, (route) => route.fulfill({ json: {
      access, checkId: failed.id, evidenceRevisionDigest: digest, eligible: true, exception: null, earlier: [] } }));
    await page.route(/\/api\/checks\/[^/]+\/drafts(?:\?|$)/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
    await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
    await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: {
      access, memberIds: [access.memberId], members: [{ memberId: access.memberId, displayName: "Mia Chen" }], nextAfter: null } }));
    await page.route(/\/api\/program\/risks(?:\?|$)/, (route) => route.fulfill({ json: { access, risks: [], nextBefore: null } }));
    await page.goto(`/?view=evidence&check=${failed.id}`);
    await expect(page.getByText(followUp.prompt), access.memberId).toBeVisible();
    await expect(page.getByRole("button", { name: "Propose exception", exact: true }), access.memberId).toHaveCount(offered);
    await expect(page.getByRole("button", { name: "Respond to follow-up", exact: true }), access.memberId).toHaveCount(offered);
  }
});

test("a change of presets alone makes the check review read its session again", () => {
  const narrowed: WorkspaceAccess = {
    ...complianceManager, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  expect(sameSession(complianceManager, { ...complianceManager })).toBe(true);
  expect(sameSession(complianceManager, narrowed)).toBe(false);
});

test("only program management holds the capability to bulk reassign control owners", () => {
  const requirement = sectionRequirements.reassignControlOwners.requires;
  expect(meets(complianceManager, requirement)).toBe(true);
  expect(meets(controlOwner, requirement)).toBe(false);
  expect(meets(contributor, requirement)).toBe(false);
  expect(meets(administrator, requirement)).toBe(false);
  expect(meets(approverPreset, requirement)).toBe(false);
});

test("an Approver opens each approval queue item from My work and approves policies, exceptions, risk acceptances and vendors without editing", async ({ page }) => {
  const priya = person("priya", "Priya Shah");
  const alex = person("alex", "Alex Approver");
  const digest = `sha256:${"a".repeat(64)}`;
  const policyRevision: components["schemas"]["PolicyRevision"] = {
    policyId: "17", revision: 1, title: "Access control policy", state: "in_review", change: null,
    content: "Privileged access is reviewed quarterly.",
    createdAt: "2026-12-01T08:00:00Z", createdByMemberId: "priya", createdBy: priya,
    submission: { submittedAt: "2026-12-01T09:00:00Z", submittedByMemberId: "priya", submittedBy: priya },
    review: null, publication: null,
  };
  const policySummary: components["schemas"]["PolicySummary"] = {
    id: "17", title: policyRevision.title, currentRevision: 1, currentState: "in_review",
    latestPublishedRevision: null, lastPublishedAt: null, createdAt: policyRevision.createdAt,
    createdByMemberId: "priya", createdBy: priya, ownerMemberId: "priya", owner: priya,
    reviewIntervalMonths: 12, inForceRevision: null, effectiveFrom: null, nextReviewOn: null,
    reviewDue: false, retiredAt: null,
  };
  let currentPolicy = policySummary;
  let currentPolicyRev = policyRevision;

  const failedCheck = {
    id: "chk-exc-1", title: "Main branch protection", description: "Main takes reviewed pull requests only.",
    repository: "northwind/payments", checkedAt: "2026-12-01T09:00:00Z", status: "failed",
    rule: "Branch protection requires review.", observations: [],
    source: { provider: "aws", targetName: "prod-account", coverage: "complete", coverageReasons: [], health: "verified" },
  } as const;
  let exceptionRecord: Record<string, unknown> = {
    id: "77", checkId: failedCheck.id, evidenceRevisionDigest: digest, state: "pending",
    ownerMemberId: "priya", owner: priya, proposedByMemberId: "priya", proposedBy: priya,
    proposedAt: "2026-12-02T09:00:00Z", expiresAt: "2027-01-15T00:00:00Z",
    reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE", reason: "Legacy branch retiring this month.",
    compensatingControl: null, riskId: null, riskTitle: null, decision: null, verifiedRetest: null,
  };

  let riskRecord: components["schemas"]["ProgramRisk"] = {
    id: "29", title: "Legacy TLS on internal collector", riskStatement: "Collector speaks TLS 1.2 on private VPC.",
    ownerMemberId: "priya", ownerActive: true, owner: priya, scopeEntries: [],
    likelihood: "low", impact: "medium", residualLikelihood: null, residualImpact: null,
    treatment: { strategy: "accept", rationale: "Isolated on private VPC until Q3." },
    annexACodes: [], treatmentItemCounts: { total: 0, open: 0, inProgress: 0, completed: 0, overdue: 0 },
    createdAt: "2026-12-01T08:00:00Z", createdByMemberId: "priya", createdBy: priya,
    revision: 1, revisedAt: "2026-12-01T08:00:00Z", revisedByMemberId: "priya", revisedBy: priya,
    exceptions: [],
    acceptance: {
      id: "55", riskRevision: 1, state: "pending", reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
      reason: "Bounded blast radius inside private VPC.", reviewOn: "2027-06-01",
      proposedAt: "2026-12-02T10:00:00Z", proposedByMemberId: "priya", proposedBy: priya, decision: null,
    },
    ownerAcceptance: null,
  };

  const tiering: components["schemas"]["Tiering"] = {
    formatVersion: 1,
    note: "Defaults",
    dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
    questions: [],
    tiers: [{ id: "low", reviewInterval: "yearly", reviewMustExamineOneOf: ["report"], source: "Internal" }],
  };
  let vendorRecord: components["schemas"]["Vendor"] = {
    id: "31", name: "Northwind Mail", service: "Transactional email", ownerMemberId: "priya", owner: priya,
    status: "proposed", dataShared: "none", processingRole: "none", country: "Ireland",
    contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null, dpaExemptionReason: null,
    tier: null, tierAnswers: null, tierAssessedOn: null, lastReviewedOn: null,
    nextReviewOn: null, reviewState: "not_scheduled", certificateState: "no_certificate", certificateName: null,
    certificateExpiresOn: null, approvedOn: null, approvedByMemberId: null, approvedBy: null, approvalConditions: null,
    endedOn: null, dataDisposition: null, dispositionConfirmation: null, change: "created", revision: 1,
    legalEntity: null, website: null, trustPageUrl: null, securityPageUrl: null, dpaUrl: null, subprocessorsUrl: null,
    catalogVendorId: null, createdAt: "2026-12-01T09:00:00Z", createdByMemberId: "priya",
    revisedAt: "2026-12-01T09:00:00Z", revisedByMemberId: "priya", revisedBy: priya,
  };

  const policyReviews: unknown[] = [];
  const exceptionDecisions: unknown[] = [];
  const riskDecisions: unknown[] = [];
  const vendorApprovals: unknown[] = [];

  await signedInAs(page, approverPreset);
  const refusedCalls = await refuseAndRecord(page, [
    /\/api\/program\/policies\/required(?:\?|$)/,
    /\/api\/program\/policies\/templates(?:\?|$)/,
    /\/api\/starter-controls(?:\?|$)/,
    /\/api\/vendors\/catalog(?:\?|$)/,
    /\/api\/vendors\/\d+\/review-questions(?:\?|$)/,
    /\/api\/remediations(?:\?|$)/,
    /\/api\/checks\/[^/]+\/drafts(?:\?|$)/,
    /\/api\/program\/risks\/\d+\/revisions(?:\?|$)/,
    /\/api\/program\/policy-audience\//,
  ]);

  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: {
    ...workQueue(approverPreset),
    groups: {
      overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, noDate: emptyGroup,
      waiting: {
        total: 3,
        nextCursor: null,
        items: [
          {
            kind: "policy_approval", primaryAction: "review_policy", id: "17", parentId: null, revision: 1,
            checkId: null, evidenceRevisionDigest: null, title: policySummary.title, detail: null,
            dueOn: null, waitingSince: "2026-12-01", count: 1,
          },
          {
            kind: "exception_decision", primaryAction: "decide_exception", id: "77", parentId: null, revision: null,
            checkId: failedCheck.id, evidenceRevisionDigest: digest, title: failedCheck.title, detail: "Legacy branch retiring this month.",
            dueOn: null, waitingSince: "2026-12-02", count: 1,
          },
          {
            kind: "risk_acceptance_decision", primaryAction: "decide_risk_acceptance", id: "29", parentId: "55", revision: 1,
            checkId: null, evidenceRevisionDigest: null, title: riskRecord.title, detail: null,
            dueOn: null, waitingSince: "2026-12-02", count: 1,
          },
        ],
      },
    },
  } }));

  // Policy routes.
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: approverPreset, policies: [currentPolicy], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/17(?:\?|$)/, (route) =>
    route.fulfill({ json: {
      access: approverPreset, policy: currentPolicy, currentRevision: currentPolicyRev,
      lastPublishedRevision: null, inForceRevision: null,
    } }));
  await page.route(/\/api\/program\/policies\/17\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: {
      access: approverPreset,
      links: [{
        id: "1",
        policy: {
          policyId: "17", title: currentPolicy.title, state: currentPolicy.currentState,
          currentRevision: 1, inForceRevision: null, nextReviewOn: null, reviewDue: false,
        },
        policyRevision: 1, controlId: "12", controlRevision: 1, controlTitle: "Review privileged access",
        requirements: [], linkedAt: "2026-12-01T08:30:00Z", linkedByMemberId: "priya", linkedBy: priya,
        unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null, current: true,
      }],
      nextBefore: null,
    } }));
  await page.route(/\/api\/program\/policies\/17\/distribution(?:\?|$)/, (route) =>
    route.fulfill({ json: {
      access: approverPreset, policyId: "17", inForceRevision: null,
      settings: { dueDays: 14, renewalIntervalMonths: null, updatedAt: null, updatedByMemberId: null, updatedBy: null },
      audienceRules: { groups: [], people: [] }, rounds: [], nextBefore: null,
      latestOpenRoundId: null, latestOpenCounts: null, renewalDueOn: null,
      legacyAssignmentsCount: 0, legacyAcknowledgedCount: 0,
    } }));
  await page.route("**/api/program/policies/17/revisions/1/review", (route) => {
    policyReviews.push(route.request().postDataJSON());
    currentPolicyRev = {
      ...currentPolicyRev, state: "approved",
      review: {
        decision: "approved", reason: "Approved by compliance approver.", reviewedAt: "2026-12-03T10:00:00Z",
        reviewedByMemberId: "alex", reviewedBy: alex, singleOperator: false,
      },
    };
    currentPolicy = { ...currentPolicy, currentState: "approved" };
    return route.fulfill({ status: 201, json: { access: approverPreset, revision: currentPolicyRev } });
  });

  // Check exception routes.
  await routeChecks(page, (route) => route.fulfill({ json: { access: approverPreset, checks: [failedCheck] } }));
  await page.route(`**/api/checks/${failedCheck.id}`, (route) =>
    route.fulfill({ json: { access: approverPreset, check: failedCheck } }));
  await page.route(`**/api/checks/${failedCheck.id}/review*`, (route) => route.fulfill({ json: {
    ...approverPreset, checkId: failedCheck.id, evidenceRevisionDigest: digest, evidence: failedCheck,
    disposition: "pending_review", currentDisposition: null, dispositionHistory: [], followUps: [],
  } }));
  await page.route(`**/api/checks/${failedCheck.id}/exceptions*`, (route) => route.fulfill({ json: {
    access: approverPreset, checkId: failedCheck.id, evidenceRevisionDigest: digest,
    eligible: true, exception: exceptionRecord, earlier: [], earlierNextBefore: null,
  } }));
  await page.route(`**/api/checks/${failedCheck.id}/exceptions/77/decision`, (route) => {
    exceptionDecisions.push(route.request().postDataJSON());
    exceptionRecord = {
      ...exceptionRecord, state: "approved",
      decision: {
        decision: "approved", reason: "Acceptable for current release.", decidedAt: "2026-12-03T10:05:00Z",
        decidedByMemberId: "alex", decidedBy: alex, decidedAs: "operator", singleOperator: false,
      },
    };
    return route.fulfill({ json: {
      access: approverPreset, checkId: failedCheck.id, evidenceRevisionDigest: digest,
      eligible: true, exception: exceptionRecord, earlier: [], earlierNextBefore: null,
    } });
  });
  await page.route(`**/api/checks/${failedCheck.id}/exceptions/77/covered-runs*`, (route) =>
    route.fulfill({ json: { exceptionId: "77", runs: [], nextBefore: null } }));

  // Risk acceptance routes.
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: approverPreset, risks: [riskRecord], nextBefore: null } }));
  await page.route(/\/api\/program\/risks\/29(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: approverPreset, risk: riskRecord } }));
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: approverPreset, links: [], nextBefore: null } }));
  await page.route("**/api/program/risks/29/treatment-items*", (route) =>
    route.fulfill({ json: { access: approverPreset, items: [], nextAfter: null } }));
  await page.route("**/api/program/risks/29/acceptances/55/decision", (route) => {
    riskDecisions.push(route.request().postDataJSON());
    riskRecord = {
      ...riskRecord,
      acceptance: {
        ...riskRecord.acceptance!, state: "approved",
        decision: {
          decision: "approved", reason: "Within risk appetite.", decidedAt: "2026-12-03T10:10:00Z",
          decidedByMemberId: "alex", decidedBy: alex, singleOperator: false,
        },
      },
    };
    return route.fulfill({ json: { access: approverPreset, risk: riskRecord } });
  });

  // Vendor routes.
  await page.route(/\/api\/vendors(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: approverPreset, tiering, vendors: [vendorRecord], total: 1, nextBefore: null, owners: [priya] } }));
  await page.route(/\/api\/vendors\/31(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: approverPreset, tiering, vendor: vendorRecord, reviews: [], revisions: [vendorRecord], revisionsNextBefore: null } }));
  await page.route("**/api/vendors/31/approval", (route) => {
    vendorApprovals.push(route.request().postDataJSON());
    vendorRecord = {
      ...vendorRecord, status: "approved", revision: 2, change: "approved",
      approvedOn: "2026-12-03", approvedByMemberId: "alex", approvedBy: alex,
    };
    return route.fulfill({ status: 201, json: { access: approverPreset, vendor: vendorRecord } });
  });

  // 1. My work & navigation visibility.
  await page.goto("/my-work");
  await expect(page.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
  const navigation = await workspaceNavigation(page);
  // Access reviews, which any internal member may be named to review.
  for (const visible of ["My work", "Policies", "Vendors", "Evidence", "Risks", "Access reviews"]) {
    await expect(navigation.getByRole("link", { name: visible, exact: true }), visible).toBeVisible();
  }
  await expect(navigation.getByRole("link", { name: "Settings", exact: true })).toBeVisible();
  for (const hidden of ["Home", "Controls", "Connectors", "Frameworks"]) {
    await expect(navigation.getByRole("link", { name: hidden, exact: true }), hidden).toHaveCount(0);
  }

  // 2. Policy approval from My work -> read-only Policy record -> approve revision.
  await page.getByRole("listitem").filter({ hasText: policySummary.title }).getByRole("link", { name: policySummary.title, exact: true }).click();
  await expect(page).toHaveURL(/\/policies\?policy=17/);
  await expect(page.getByRole("heading", { name: policySummary.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Review revision", exact: true })).toBeVisible();
  for (const absent of ["New draft revision", "Assign policy", "More policy actions"]) {
    await expect(page.getByRole("button", { name: absent, exact: true }), absent).toHaveCount(0);
  }
  await page.getByRole("tab", { name: "Controls", exact: true }).click();
  await expect(page.getByText("Review privileged access", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Review privileged access" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Link controls" })).toHaveCount(0);
  await page.getByRole("tab", { name: "Acknowledgements", exact: true }).click();
  await expect(page.getByText("No distribution rounds yet", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Send reminders" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Start renewal round" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More acknowledgement actions" })).toHaveCount(0);
  await page.getByRole("tab", { name: "Revision", exact: true }).click();
  await page.getByRole("button", { name: "Review revision", exact: true }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Review revision" });
  await reviewDrawer.getByRole("radio", { name: /^Approve/ }).check();
  await reviewDrawer.getByLabel("Review reason").fill("Approved by compliance approver.");
  await reviewDrawer.getByLabel("Effective from").fill("4 Jan 2027");
  await reviewDrawer.getByLabel("Effective from").press("Enter");
  await reviewDrawer.getByRole("button", { name: "Record review", exact: true }).click();
  await expect(reviewDrawer).toHaveCount(0);
  expect(policyReviews).toHaveLength(1);

  // Policies list stays read-only (no New policy / Start from template).
  await page.goto("/policies");
  await expect(page.getByRole("heading", { name: "Policies", level: 1, exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "New policy" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Start from template" })).toHaveCount(0);

  // 3. Check exception decision from My work -> CheckPeek -> Evidence -> decide without proposing or editing.
  await page.goto("/my-work");
  await page.getByRole("listitem").filter({ hasText: failedCheck.title }).getByRole("link", { name: failedCheck.title, exact: true }).click();
  const checkPeek = page.getByRole("dialog", { name: failedCheck.title });
  await expect(checkPeek).toBeVisible();
  await checkPeek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(/\/evidence\?check=chk-exc-1/);
  await expect(page.getByRole("button", { name: "Record exception decision", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Propose exception" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Choose verified retest" })).toHaveCount(0);
  await page.getByRole("button", { name: "Record exception decision", exact: true }).click();
  const excDrawer = page.getByRole("dialog", { name: "Record exception decision" });
  await excDrawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await excDrawer.getByLabel("Decision rationale").fill("Acceptable for current release.");
  await excDrawer.getByRole("button", { name: "Save exception decision", exact: true }).click();
  await expect(excDrawer).toHaveCount(0);
  expect(exceptionDecisions).toHaveLength(1);

  // 4. Risk acceptance decision from My work -> Acceptance tab directly -> decide without editing/proposing.
  await page.goto("/my-work");
  await page.getByRole("listitem").filter({ hasText: riskRecord.title }).getByRole("link", { name: riskRecord.title, exact: true }).click();
  await expect(page).toHaveURL(/\/risk-register\?risk=29&tab=acceptance$/);
  await expect(page.getByRole("heading", { name: riskRecord.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Decide acceptance", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Reassess" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Propose acceptance" })).toHaveCount(0);
  await page.getByRole("button", { name: "Decide acceptance", exact: true }).click();
  const riskDrawer = page.getByRole("dialog", { name: "Decide acceptance" });
  await riskDrawer.getByRole("radio", { name: "Approve", exact: true }).check();
  await riskDrawer.getByLabel("Decision rationale").fill("Within risk appetite.");
  await riskDrawer.getByRole("button", { name: "Save acceptance decision", exact: true }).click();
  await expect(riskDrawer).toHaveCount(0);
  expect(riskDecisions).toHaveLength(1);
  await page.getByRole("navigation", { name: "Risk navigation" }).getByRole("link", { name: "Risks", exact: true }).click();
  await expect(page).toHaveURL(/\/risk-register$/);
  await expect(page.getByRole("table", { name: "Recorded risks" }).getByText(riskRecord.title)).toBeVisible();
  await expect(page.getByRole("button", { name: "Add risk" })).toHaveCount(0);

  // 5. Vendors read-only + Approve proposed vendor (even without tier) -> no edit actions.
  await page.goto("/vendors");
  await expect(page.getByRole("link", { name: vendorRecord.name })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add vendor" })).toHaveCount(0);
  await page.goto("/vendors?vendor=31");
  await expect(page.getByRole("heading", { name: vendorRecord.name, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: `More actions for ${vendorRecord.name}` })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Answer questions" })).toHaveCount(0);
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  const approveDrawer = page.getByRole("dialog", { name: "Approve vendor" });
  await approveDrawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(approveDrawer).toHaveCount(0);
  expect(vendorApprovals).toHaveLength(1);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Mark in use" })).toHaveCount(0);

  expect(refusedCalls).toEqual([]);
});

test("a control owner requests and reviews evidence only on controls they own, and is not offered reassign", async ({ page }) => {
  const jonas = person("jonas", "Jonas Weber");
  const digest = `sha256:${"d".repeat(64)}`;
  const makeRequest = (control: Control, id: string, submitted: boolean): EvidenceRequest => ({
    id, controlId: control.id, controlRevision: 1, controlTitle: control.title,
    prompt: submitted ? `Submitted export for ${control.title}` : `Open request for ${control.title}`,
    assigneeMemberId: jonas.id, assigneeActive: true, assignee: jonas, dueOn: "2030-01-10",
    requestedAt: "2026-12-01T09:00:00Z", requestedByMemberId: control.ownerMemberId, requestedBy: control.owner,
    status: submitted ? "submitted" : "open", overdue: false,
    submission: submitted ? {
      attempt: 1, submittedAt: "2026-12-03T10:00:00Z", submittedByMemberId: jonas.id, submittedBy: jonas, manualEvidenceId: null,
      evidence: {
        controlRevision: 1, title: "Signed quarterly access review", documentReference: "access-review-export",
        documentDigest: digest, evidenceOn: "2026-03-31", coversFrom: null, coversTo: null, validUntil: null,
        recordedAt: "2026-12-03T10:00:00Z",
      },
    } : null,
    history: [], reassignments: [],
  });
  const ownSubmitted = makeRequest(ownControl, "22", true);
  const ownOpen = makeRequest(ownControl, "21", false);
  const otherSubmitted = makeRequest(otherControl, "32", true);
  const otherOpen = makeRequest(otherControl, "31", false);
  const byControl: Record<string, EvidenceRequest[]> = {
    [ownControl.id]: [ownSubmitted, ownOpen],
    [otherControl.id]: [otherSubmitted, otherOpen],
  };

  await signedInAs(page, controlOwner);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: controlOwner, controls: [ownControl, otherControl], nextBefore: null } }));
  for (const control of [ownControl, otherControl]) {
    await page.route(`**/api/controls/${control.id}/revisions*`, (route) =>
      route.fulfill({ json: { access: controlOwner, revisions: [control], nextBefore: null } }));
  }
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: controlOwner, items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: controlOwner, version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: controlOwner, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: controlOwner, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: controlOwner, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: controlOwner, configuredAccountId: null, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? ownControl.id;
    return route.fulfill({
      json: {
        access: controlOwner, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
  await page.route("**/api/controls/*/restore-drills*", (route) =>
    route.fulfill({ json: { access: controlOwner, drills: [], nextBefore: null } }));
  await page.route("**/api/workspace/members?*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role") ?? "";
    return route.fulfill({ json: memberPage(controlOwner, role === "participant" ? [[jonas.id, jonas.displayName]] : [["omar", "Omar Haddad"]]) });
  });

  const createdRequests: unknown[] = [];
  const recordedReviews: unknown[] = [];
  for (const control of [ownControl, otherControl]) {
    await page.route(new RegExp(`/api/controls/${control.id}/evidence-requests(?:\\?|$)`), (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as { assigneeMemberId: string; prompt: string; dueOn: string };
        createdRequests.push({
          controlId: control.id, assigneeMemberId: body.assigneeMemberId, prompt: body.prompt, dueOn: body.dueOn,
        });
        return route.fulfill({
          status: 201,
          json: {
            access: controlOwner,
            request: {
              ...ownOpen, id: "23", controlId: control.id, controlTitle: control.title,
              assigneeMemberId: body.assigneeMemberId, assignee: jonas, prompt: body.prompt, dueOn: body.dueOn,
              requestedByMemberId: controlOwner.memberId, requestedBy: ownControl.owner,
            },
          },
        });
      }
      return route.fulfill({ json: { access: controlOwner, requests: byControl[control.id], nextBefore: null } });
    });
    for (const req of byControl[control.id]!) {
      await page.route(new RegExp(`/api/controls/${control.id}/evidence-requests/${req.id}$`), (route) =>
        route.fulfill({ json: { access: controlOwner, request: req } }));
    }
  }
  await page.route(`**/api/controls/${ownControl.id}/evidence-requests/${ownSubmitted.id}/review`, (route) => {
    const body = route.request().postDataJSON() as { attempt: number; review: { kind: "accepted"; reason: string } };
    recordedReviews.push(body);
    return route.fulfill({
      status: 201,
      json: {
        access: controlOwner,
        request: {
          ...ownSubmitted,
          submission: { ...ownSubmitted.submission!, manualEvidenceId: "82" },
          review: {
            decision: "accepted", reason: body.review.reason, manualEvidenceId: "82",
            reviewedAt: "2026-12-04T09:30:00Z", reviewedByMemberId: controlOwner.memberId, reviewedBy: ownControl.owner,
            followUpRequestId: null, independent: true,
          },
        },
      },
    });
  });

  // Control peek: Request evidence is offered on own control only.
  await page.goto("/?view=controls");
  await page.getByRole("link", { name: otherControl.title }).click();
  const otherPeek = page.getByRole("dialog", { name: otherControl.title, exact: true });
  await expect(otherPeek.getByRole("button", { name: `Actions for ${otherControl.title}`, exact: true })).toHaveCount(0);
  await otherPeek.getByRole("link", { name: "Open full record", exact: true }).click();
  const otherPanel = page.getByRole("region", { name: "Evidence requests", exact: true });
  await expect(otherPanel).toContainText(otherSubmitted.prompt);
  await expect(otherPanel.getByRole("button", { name: "Request evidence", exact: true })).toHaveCount(0);
  await expect(otherPanel.getByRole("button", { name: "Review submission", exact: true })).toHaveCount(0);
  await expect(otherPanel.getByRole("button", { name: "Reassign", exact: true })).toHaveCount(0);
  await expect(otherPanel.getByRole("button", { name: "Change due date", exact: true })).toHaveCount(0);
  await expect(otherPanel.getByRole("button", { name: `More actions for ${otherOpen.prompt}`, exact: true })).toHaveCount(0);

  // Focused evidence request (both submitted and open) on another member's control hides Review, Reassign, and Change due date.
  await page.goto(`/controls?control=${otherControl.id}&request=${otherSubmitted.id}`);
  await expect(page.getByRole("heading", { level: 1, name: otherSubmitted.prompt })).toBeVisible();
  await expect(page.getByRole("button", { name: "Review submission", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "More evidence request actions", exact: true })).toHaveCount(0);

  await page.goto(`/controls?control=${otherControl.id}&request=${otherOpen.id}`);
  await expect(page.getByRole("heading", { level: 1, name: otherOpen.prompt })).toBeVisible();
  await expect(page.getByRole("button", { name: "More evidence request actions", exact: true })).toHaveCount(0);

  // Focused evidence request on own control offers Review submission on submitted requests and hides Reassign / Change due date on open requests.
  await page.goto(`/controls?control=${ownControl.id}&request=${ownSubmitted.id}`);
  await expect(page.getByRole("heading", { level: 1, name: ownSubmitted.prompt })).toBeVisible();
  await expect(page.getByRole("button", { name: "Review submission", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "More evidence request actions", exact: true })).toHaveCount(0);

  await page.goto(`/controls?control=${ownControl.id}&request=${ownOpen.id}`);
  await expect(page.getByRole("heading", { level: 1, name: ownOpen.prompt })).toBeVisible();
  await expect(page.getByRole("button", { name: "More evidence request actions", exact: true })).toHaveCount(0);

  // Control peek + Evidence tab on own control: Request evidence and Review submission work; Reassign / Change due date stay hidden even on open requests.
  await page.goto("/?view=controls");
  await page.getByRole("link", { name: ownControl.title }).click();
  const ownPeek = page.getByRole("dialog", { name: ownControl.title, exact: true });
  await ownPeek.getByRole("button", { name: `Actions for ${ownControl.title}`, exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Request evidence", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await ownPeek.getByRole("link", { name: "Open full record", exact: true }).click();
  const ownPanel = page.getByRole("region", { name: "Evidence requests", exact: true });
  await expect(ownPanel).toContainText(ownSubmitted.prompt);
  await expect(ownPanel).toContainText(ownOpen.prompt);
  await expect(ownPanel.getByRole("button", { name: "Reassign", exact: true })).toHaveCount(0);
  await expect(ownPanel.getByRole("button", { name: "Change due date", exact: true })).toHaveCount(0);
  await expect(ownPanel.getByRole("button", { name: `More actions for ${ownOpen.prompt}`, exact: true })).toHaveCount(0);

  await ownPanel.getByRole("button", { name: "Request evidence", exact: true }).click();
  const requestDrawer = page.getByRole("dialog", { name: "Request evidence", exact: true });
  await requestDrawer.getByRole("combobox", { name: /^Assignee\b/ }).click();
  await page.getByRole("option", { name: /^Jonas Weber/ }).click();
  await requestDrawer.getByLabel("Evidence requested").fill("Provide the Q1 access export.");
  await requestDrawer.getByLabel("Due date (UTC)").fill("2030-01-15");
  await requestDrawer.getByRole("button", { name: "Send request", exact: true }).click();
  await expect(requestDrawer).toHaveCount(0);
  expect(createdRequests).toEqual([
    { controlId: ownControl.id, assigneeMemberId: jonas.id, prompt: "Provide the Q1 access export.", dueOn: "2030-01-15" },
  ]);

  await ownPanel.getByRole("button", { name: `More actions for ${ownSubmitted.prompt}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Review submission", exact: true }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Review evidence", exact: true });
  await reviewDrawer.getByRole("radio", { name: "Accept evidence", exact: true }).check();
  await reviewDrawer.getByLabel("Review reason").fill("Complete and signed.");
  await reviewDrawer.getByRole("button", { name: "Record review", exact: true }).click();
  await expect(reviewDrawer).toHaveCount(0);
  expect(recordedReviews).toEqual([
    expect.objectContaining({ attempt: 1, review: { kind: "accepted", reason: "Complete and signed." } }),
  ]);
});
