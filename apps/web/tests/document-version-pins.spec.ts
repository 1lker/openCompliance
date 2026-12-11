import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { mockPeriodPreview } from "./periodPreviewMock";
import { person } from "./support/people";
import { releasedTeam } from "./support/auditTeam";
import { changePolicy, chooseAuditType, routeAssuranceChoices } from "./support/engagementAssurance";
import {
  chooseEvidenceTypes,
  documentVersionCandidate,
  policyCandidate,
  routeEvidenceCandidates,
  showTrayItems,
  trayCount,
} from "./support/engagementPicker";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } as const;
const reviewer = { workspaceId: "northwind", memberId: "marco-ruiz", role: "reviewer" } as const;
const control = {
  id: "12", title: "Quarterly access review", objective: "Confirm timely access reviews.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, owner: { id: operator.memberId, displayName: "Priya Shah", active: true },
  applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-01-12", createdByMemberId: operator.memberId, createdAt: "2026-12-01T09:00:00Z",
  revision: 2, revisedByMemberId: operator.memberId, revisedBy: person(operator.memberId, "Priya Shah"), revisedAt: "2026-12-01T12:00:00Z",
} satisfies components["schemas"]["Control"];
const digestOne = `sha256:${"4e".repeat(32)}`;
const digestTwo = `sha256:${"a7".repeat(32)}`;
const pin = {
  id: "41", controlId: control.id, controlRevision: 2, documentId: "7", documentTitle: "Access review register",
  version: 1, digest: digestOne, fileName: "access-review-q3.pdf", contentType: "application/pdf", sizeBytes: 48213,
  uploadedAt: "2026-10-02T08:15:00Z", evidenceOn: "2026-09-30", pinnedByMemberId: operator.memberId,
  pinnedByName: "Priya Shah", pinnedAt: "2026-10-03T09:00:00Z", latestVersion: 2, newerVersionExists: true,
} satisfies components["schemas"]["DocumentPin"];
const engagement = {
  id: "audit-1", workspaceId: "northwind", title: "Q3 access review audit", ...releasedTeam,
  createdByMemberId: operator.memberId, periodFrom: "2026-07-01", periodUntil: "2026-10-01", periodState: "ended",
  createdAt: "2026-10-04T12:00:00Z",
  createdBy: person(operator.memberId, "Priya Shah"),
} satisfies components["schemas"]["AuditEngagement"];
const selected = {
  controlId: control.id, pinId: pin.id, documentId: pin.documentId, documentTitle: pin.documentTitle, version: 1,
  digest: digestOne, fileName: pin.fileName, contentType: pin.contentType, sizeBytes: pin.sizeBytes,
  uploadedAt: pin.uploadedAt, evidenceOn: pin.evidenceOn, withdrawnByMemberId: null, withdrawnByName: null,
  withdrawnAt: null, withdrawnReason: null,
} satisfies components["schemas"]["SelectedDocumentVersion"];
const withdrawn = {
  ...selected, pinId: "42", documentId: "8", documentTitle: "Joiner and leaver log", fileName: "joiners-q3.csv",
  contentType: "text/csv", digest: digestTwo, withdrawnByMemberId: operator.memberId, withdrawnByName: "Priya Shah",
  withdrawnAt: "2026-10-05T10:30:00Z", withdrawnReason: "Superseded during fieldwork",
} satisfies components["schemas"]["SelectedDocumentVersion"];

async function mockSession(page: Page, access: typeof operator | typeof reviewer) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  // The workspace shell and the create form read the check list from /api/checks or its paged form,
  // /api/check-summaries; both answer with no checks.
  await page.route((url) => url.pathname === "/api/checks" || url.pathname === "/api/check-summaries",
    (route) => route.fulfill({ json: { access, checks: [], nextCursor: null } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) => route.fulfill({ json: { access, risks: [], nextBefore: null } }));
}

async function mockControlRecord(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: operator, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
}

test("a control keeps its pinned version, notes the newer one and pins an exact version with its evidence date", async ({ page }) => {
  await mockSession(page, operator);
  await mockControlRecord(page);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  const writes: components["schemas"]["PinDocumentVersion"][] = [];
  await page.route("**/api/controls/12/document-pins*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as components["schemas"]["PinDocumentVersion"];
      writes.push(body);
      return route.fulfill({ status: 201, json: { access: operator, pin: { ...pin, id: "43", version: 2, digest: digestTwo, evidenceOn: body.evidenceOn, newerVersionExists: false } } });
    }
    return route.fulfill({ json: { access: operator, pins: [pin], nextBefore: null } });
  });
  await page.route("**/api/documents", (route) => route.fulfill({
    json: { access: operator, documents: [{ id: "7", title: pin.documentTitle }], total: 1, nextBefore: null,
      limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } },
  }));
  await page.route("**/api/documents/7", (route) => route.fulfill({
    json: { access: operator, document: { id: "7", title: pin.documentTitle }, nextBefore: null,
      limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] },
      versions: [
        { version: 2, digest: digestTwo, sizeBytes: 50211, contentType: "application/pdf", fileName: "access-review-q4.pdf", uploadedByMemberId: operator.memberId, uploadedAt: "2026-11-02T08:00:00Z" },
        { version: 1, digest: digestOne, sizeBytes: 48213, contentType: "application/pdf", fileName: pin.fileName, uploadedByMemberId: operator.memberId, uploadedAt: pin.uploadedAt },
      ] },
  }));

  await page.goto("/controls/12");
  const section = page.getByRole("region", { name: "Pinned documents", exact: true });
  const item = section.getByRole("listitem").filter({ hasText: pin.documentTitle });
  await expect(item.getByText(/^Version 1 ·/)).toBeVisible();
  await expect(item.getByText(/Version 2 is newer/)).toBeVisible();
  await expect(item.locator(`time[datetime="${pin.evidenceOn}"]`)).toBeVisible();
  await expect(item.locator(`time[datetime="${pin.uploadedAt}"]`)).toBeVisible();
  await expect(item.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(item.getByText(digestOne)).toHaveCount(0);

  await section.getByRole("button", { name: "Pin document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Pin document" });
  await drawer.getByRole("button", { name: "Pin version" }).click();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: pin.documentTitle }).click();
  await expect(drawer.getByRole("combobox", { name: "Version" })).toContainText("Version 2");
  await drawer.getByLabel("Evidence date").fill("2026-12-31");
  await drawer.getByRole("button", { name: "Pin version" }).click();
  await expect(page.getByRole("dialog", { name: "Pin document" })).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^pin-/),
    expectedRevision: 2, documentId: "7", version: 2, evidenceOn: "2026-12-31",
  }]);
});

test("the reviewer downloads only the selected version and sees a withdrawn one with who and when", async ({ page }) => {
  await mockSession(page, reviewer);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: reviewer, engagement, selections: [], documentVersions: [selected, withdrawn] },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }));

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const section = page.getByRole("region", { name: "Documents", exact: true });
  const active = section.getByRole("listitem").filter({ hasText: selected.documentTitle });
  await expect(active.getByRole("link", { name: "Download version 1" }))
    .toHaveAttribute("href", "/api/audit-engagements/audit-1/documents/7/versions/1/download");
  await expect(active.locator(`time[datetime="${selected.evidenceOn}"]`)).toBeVisible();
  const gone = section.getByRole("listitem").filter({ hasText: withdrawn.documentTitle });
  await expect(gone.getByText("Withdrawn", { exact: true })).toBeVisible();
  await expect(gone.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(gone.locator(`time[datetime="${withdrawn.withdrawnAt}"]`)).toBeVisible();
  await expect(gone.getByRole("link")).toHaveCount(0);
  await expect(gone).toContainText(truncateMiddle(digestTwo));
  await expect(gone).not.toContainText(digestTwo);
  await expect(gone.getByRole("button", { name: "Copy SHA-256 hash" })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "More document actions" })).toHaveCount(0);
  // Only the operator adds evidence.
  await expect(page.getByRole("button", { name: "Add evidence" })).toHaveCount(0);
});

test("the operator withdraws the reviewer's access to a selected version after confirming", async ({ page }) => {
  await mockSession(page, operator);
  let current: components["schemas"]["SelectedDocumentVersion"] = selected;
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], documentVersions: [current] },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  const withdrawals: unknown[] = [];
  await page.route("**/api/audit-engagements/audit-1/documents/7/versions/1/withdraw", (route) => {
    const body = route.request().postDataJSON() as { reason?: string };
    withdrawals.push(body);
    current = {
      ...withdrawn,
      documentId: "7",
      documentTitle: selected.documentTitle,
      digest: digestOne,
      withdrawnReason: body.reason ?? null,
    };
    return route.fulfill({ json: { access: operator, selection: current } });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const section = page.getByRole("region", { name: "Documents", exact: true });
  await section.getByRole("button", { name: "More document actions" }).click();
  await page.getByRole("menuitem", { name: "Withdraw access" }).click();
  const dialog = page.getByRole("dialog", { name: `Withdraw "${selected.documentTitle}"?` });
  await dialog.getByLabel("Reason").fill("Included personal data outside engagement scope");
  await dialog.getByRole("button", { name: "Withdraw access" }).click();
  await expect(section.getByText("Withdrawn", { exact: true })).toBeVisible();
  expect(withdrawals).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    reason: "Included personal data outside engagement scope",
  }]);
  await expect(section.getByRole("link")).toHaveCount(0);
});

test("the create form selects a pinned version inside the period and sends it as a document selection", async ({ page }) => {
  await mockSession(page, operator);
  await mockPeriodPreview(page, { "41": { date: pin.evidenceOn, kind: "evidence_dated" }, "44": { date: "2026-10-02", kind: "evidence_dated" } });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  await routeEvidenceCandidates(page, operator, [
    documentVersionCandidate({
      controlId: control.id,
      controlTitle: control.title,
      controlRevision: control.revision,
      pinId: pin.id,
      documentId: pin.documentId,
      documentTitle: pin.documentTitle,
      version: pin.version,
      fileName: pin.fileName,
      evidenceOn: pin.evidenceOn,
      pinnedAt: pin.pinnedAt,
      newerVersionExists: pin.newerVersionExists,
    }),
    documentVersionCandidate({
      controlId: control.id,
      controlTitle: control.title,
      controlRevision: control.revision,
      pinId: "44",
      documentId: "10",
      documentTitle: "October access register",
      version: 1,
      fileName: "october-access.pdf",
      evidenceOn: "2026-10-02",
      pinnedAt: "2026-10-02T09:00:00Z",
    }),
  ]);
  const writes: components["schemas"]["CreateAuditEngagement"][] = [];
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } });
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: engagement });
  });
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], documentVersions: [selected] },
  }));

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await form.getByLabel("Engagement title").fill(engagement.title);
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill(engagement.periodUntil);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  await chooseEvidenceTypes(page, ["Document version"], form);
  const table = form.getByRole("table", { name: "Evidence records", exact: true });
  const outside = table.getByRole("row").filter({ hasText: "October access register" });
  await expect(outside).toContainText("outside period");
  const inside = table.getByRole("row").filter({ hasText: pin.documentTitle });
  await expect(inside).toContainText("in period");
  await inside.getByRole("checkbox").check();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");
  await showTrayItems(form);
  await expect(form.getByLabel("Selected items", { exact: true })).toContainText(pin.documentTitle);
  await form.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(page.getByRole("heading", { name: engagement.title, exact: true })).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ documentVersionSelections: [{ controlId: control.id, pinId: pin.id }] });
});

test("the operator adds a policy and a document to a released engagement, and both read as pinned", async ({ page }) => {
  await mockSession(page, operator);
  await routeAssuranceChoices(page, operator);
  await mockPeriodPreview(page, {
    [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" },
    [changePolicy.id]: { date: "2026-07-01", kind: "in_force" },
  });
  await routeEvidenceCandidates(page, operator, [
    policyCandidate(changePolicy),
    documentVersionCandidate({
      controlId: control.id,
      controlTitle: control.title,
      controlRevision: control.revision,
      pinId: pin.id,
      documentId: pin.documentId,
      documentTitle: pin.documentTitle,
      version: pin.version,
      fileName: pin.fileName,
      evidenceOn: pin.evidenceOn,
      pinnedAt: pin.pinnedAt,
      newerVersionExists: pin.newerVersionExists,
    }),
  ]);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  let added = false;
  const policy = { policyId: changePolicy.id, revision: 2, title: changePolicy.title, effectiveFrom: "2026-03-01" };
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: added
      ? { access: operator, engagement, selections: [], documentVersions: [selected], policies: [policy] }
      : { access: operator, engagement, selections: [] },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  const writes: components["schemas"]["AddEngagementEvidence"][] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    writes.push(route.request().postDataJSON());
    added = true;
    return route.fulfill({ status: 201, json: engagement });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  // Adding evidence is the action of the Selected evidence section, not of the engagement's header.
  const addEvidence = page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true });
  await expect(addEvidence).toBeVisible();
  await addEvidence.click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const submit = drawer.getByRole("button", { name: "Add evidence", exact: true });
  // Nothing chosen, nothing to add.
  await expect(submit).toHaveAttribute("aria-disabled", "true");
  const pickerTable = drawer.getByRole("table", { name: "Evidence records", exact: true });
  await pickerTable.getByRole("checkbox", { name: changePolicy.title, exact: true }).check();
  await pickerTable.getByRole("checkbox", { name: pin.documentTitle, exact: true }).check();
  await submit.click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, policyIds: [changePolicy.id],
    documentVersionSelections: [{ controlId: control.id, pinId: pin.id }],
  }]);
  await expect(page.getByRole("region", { name: "Documents", exact: true }).getByRole("listitem").filter({ hasText: pin.documentTitle })
    .getByRole("link", { name: "Download version 1" })).toBeVisible();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true })
    .getByRole("link", { name: "Policies & scope", exact: true })
    .click();
  await expect(page.getByRole("list", { name: "Pinned policy versions" })).toContainText(changePolicy.title);
});
