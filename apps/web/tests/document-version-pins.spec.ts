import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { mockPeriodPreview } from "./periodPreviewMock";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { releasedTeam } from "./support/auditTeam";
import { changePolicy, chooseAuditType, routeAssuranceChoices } from "./support/engagementAssurance";
import {
  chooseEvidenceTypes,
  documentVersionCandidate,
  internalAuditCandidate,
  policyCandidate,
  riskCandidate,
  routeEvidenceCandidates,
  showTrayItems,
  trayCount,
} from "./support/engagementPicker";
import { chooseSectionPicker } from "./support/sectionPicker";
import { dismissToasts, notifications } from "./support/toast";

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

test("a control keeps its pinned version, notes the newer one and pins an exact version with its evidence date", { tag: "@narrow" }, async ({ page }) => {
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
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

const throughToken = "Backup script";

test("a version a token uploaded names the token in the pinned list and in the pin form, and a member's upload does not", async ({ page }) => {
  await mockSession(page, operator);
  await mockControlRecord(page);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  const tokenPin = { ...pin, id: "46", documentId: "9", documentTitle: "Key rotation receipts", uploadedThrough: throughToken };
  await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({
    json: { access: operator, pins: [tokenPin, pin], nextBefore: null },
  }));
  const limits = { maxBytes: 8388608, contentTypes: ["application/pdf"] };
  await page.route((url) => url.pathname === "/api/documents", (route) => route.fulfill({
    json: { access: operator, documents: [{ id: "7", title: pin.documentTitle }], total: 1, nextBefore: null, limits },
  }));
  const version = (number: number, uploadedAt: string, uploadedThrough?: string) => ({
    version: number, digest: number === 1 ? digestOne : digestTwo, sizeBytes: 48213, contentType: "application/pdf",
    fileName: `access-review-v${number}.pdf`, uploadedByMemberId: operator.memberId, uploadedAt,
    ...(uploadedThrough ? { uploadedThrough } : {}),
  });
  await page.route((url) => url.pathname === "/api/documents/7", (route) => route.fulfill({ json: {
    access: operator, document: { id: "7", title: pin.documentTitle }, limits, nextBefore: null,
    versions: [version(2, "2026-11-02T08:00:00Z"), version(1, "2026-03-02T08:00:00Z", throughToken)],
  } }));

  await page.goto("/controls/12");
  const section = page.getByRole("region", { name: "Pinned documents", exact: true });
  await expect(section.getByRole("listitem").filter({ hasText: tokenPin.documentTitle })).toContainText(throughToken);
  const member = section.getByRole("listitem").filter({ hasText: pin.documentTitle });
  await expect(member).toBeVisible();
  await expect(member).not.toContainText(/API token/);

  // The version choices of the pin form say the same of each version.
  await section.getByRole("button", { name: "Pin document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Pin document" });
  await drawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: pin.documentTitle }).click();
  const versions = drawer.getByRole("combobox", { name: "Version" });
  await expect(versions).toContainText("Version 2");
  await expect(versions).not.toContainText(/API token/);
  await versions.click();
  await expect(page.getByRole("option", { name: /^Version 1/ })).toContainText(throughToken);
});

test("pinned document and audit engagement decoders reject null or blank uploadedThrough", async ({ page }) => {
  await mockSession(page, operator);
  await mockControlRecord(page);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  for (const invalid of [null, "   "]) {
    await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({
      json: { access: operator, pins: [{ ...pin, uploadedThrough: invalid }], nextBefore: null },
    }));
    await page.goto("/controls/12");
    const section = page.getByRole("region", { name: "Pinned documents", exact: true });
    await expect(section.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
    await expect(section.getByRole("listitem")).toHaveCount(0);
  }
  await mockSession(page, reviewer);
  let detailReads = 0;
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => {
    detailReads += 1;
    return route.fulfill({
      json: { access: reviewer, engagement, selections: [], documentVersions: [{ ...selected, uploadedThrough: "   " }] },
    });
  });
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }));
  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  await expect.poll(() => detailReads).toBeGreaterThan(0);
  await expect(page.getByText(selected.documentTitle)).toHaveCount(0);
});

test("the engagement picker names the token that uploaded a pinned version, and not a member's upload", async ({ page }) => {
  await mockSession(page, operator);
  await mockPeriodPreview(page, { "41": { date: pin.evidenceOn, kind: "evidence_dated" }, "47": { date: pin.evidenceOn, kind: "evidence_dated" } });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  await routeEvidenceCandidates(page, operator, [
    documentVersionCandidate({
      controlId: control.id,
      controlTitle: control.title,
      controlRevision: control.revision,
      pinId: "47",
      documentId: "9",
      documentTitle: "Key rotation receipts",
      version: 1,
      fileName: "key-rotation-q3.pdf",
      evidenceOn: pin.evidenceOn,
      pinnedAt: "2026-10-03T10:00:00Z",
      uploadedThrough: throughToken,
    }),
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
  await page.route("**/api/audit-engagements", (route) => route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }));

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
  const rows = form.getByRole("table", { name: "Evidence records", exact: true }).getByRole("row").filter({ has: page.getByRole("checkbox") });
  await expect(rows.filter({ hasText: "Key rotation receipts" })).toContainText(throughToken);
  const member = rows.filter({ hasText: pin.documentTitle });
  await expect(member).toBeVisible();
  await expect(member).not.toContainText(/API token/);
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

test("the reviewer sees which selected version came through an API token, and only that one", async ({ page }) => {
  const fromToken = { ...selected, documentId: "9", pinId: "46", documentTitle: "Key rotation receipts", uploadedThrough: throughToken };
  await mockSession(page, reviewer);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: reviewer, engagement, selections: [], documentVersions: [selected, fromToken] },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }));

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const section = page.getByRole("region", { name: "Documents", exact: true });
  await expect(section.getByRole("listitem").filter({ hasText: fromToken.documentTitle })).toContainText(throughToken);
  const member = section.getByRole("listitem").filter({ hasText: selected.documentTitle });
  await expect(member.getByRole("link", { name: "Download version 1" })).toBeVisible();
  await expect(member).not.toContainText(/API token/);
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

test("the create form selects a pinned version inside the period and sends it as a document selection", { tag: "@matrix" }, async ({ page }) => {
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

test("the pin drawer searches documents and reaches older documents and versions page by page", async ({ page }) => {
  await mockSession(page, operator);
  await mockControlRecord(page);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  const writes: components["schemas"]["PinDocumentVersion"][] = [];
  await page.route("**/api/controls/12/document-pins*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as components["schemas"]["PinDocumentVersion"];
      writes.push(body);
      return route.fulfill({ status: 201, json: { access: operator, pin: { ...pin, id: "45", documentId: "3", documentTitle: "Vendor security policy", version: 1, evidenceOn: body.evidenceOn, newerVersionExists: true } } });
    }
    return route.fulfill({ json: { access: operator, pins: [pin], nextBefore: null } });
  });
  const limits = { maxBytes: 8388608, contentTypes: ["application/pdf"] };
  const documentReads: string[] = [];
  await page.route((url) => url.pathname === "/api/documents", (route) => {
    const query = new URL(route.request().url()).searchParams;
    documentReads.push(query.toString());
    const documents = query.get("search") === "vendor"
      ? [{ id: "3", title: "Vendor security policy" }]
      : query.get("before") === "7"
        ? [{ id: "3", title: "Vendor security policy" }]
        : [{ id: "7", title: pin.documentTitle }];
    const nextBefore = query.has("search") || query.has("before") ? null : "7";
    return route.fulfill({ json: { access: operator, documents, total: 2, nextBefore, limits } });
  });
  const version = (number: number, uploadedAt: string) => ({
    version: number, digest: number === 1 ? digestOne : digestTwo, sizeBytes: 48213, contentType: "application/pdf",
    fileName: `vendor-security-v${number}.pdf`, uploadedByMemberId: operator.memberId, uploadedAt,
  });
  await page.route((url) => url.pathname === "/api/documents/3", (route) => {
    const older = new URL(route.request().url()).searchParams.get("before") === "2";
    return route.fulfill({ json: {
      access: operator, document: { id: "3", title: "Vendor security policy" }, limits,
      versions: older ? [version(1, "2026-03-02T08:00:00Z")] : [version(2, "2026-11-02T08:00:00Z")],
      nextBefore: older ? null : "2",
    } });
  });

  await page.goto("/controls/12");
  await page.getByRole("region", { name: "Pinned documents", exact: true }).getByRole("button", { name: "Pin document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Pin document" });
  await drawer.getByRole("button", { name: "Load more documents" }).click();
  await expect(drawer.getByRole("button", { name: "Load more documents" })).toHaveCount(0);
  await drawer.getByRole("combobox", { name: "Document" }).click();
  await expect(page.getByRole("option")).toHaveText([pin.documentTitle, "Vendor security policy"]);
  await page.getByRole("option", { name: "Vendor security policy" }).click();
  await expect(drawer.getByRole("combobox", { name: "Version" })).toContainText("Version 2");
  await drawer.getByRole("button", { name: "Load older versions" }).click();
  await expect(drawer.getByRole("button", { name: "Load older versions" })).toHaveCount(0);
  await drawer.getByRole("combobox", { name: "Version" }).click();
  await page.getByRole("option", { name: /^Version 1,/ }).click();
  await drawer.getByLabel("Search documents").fill("vendor");
  await expect.poll(() => documentReads.at(-1)).toBe("search=vendor");
  await expect(drawer.getByRole("combobox", { name: "Document" })).toContainText("Vendor security policy");
  await drawer.getByLabel("Evidence date").fill("2026-03-31");
  await drawer.getByRole("button", { name: "Pin version" }).click();
  await expect(page.getByRole("dialog", { name: "Pin document" })).toHaveCount(0);
  expect(documentReads).toEqual(["", "before=7", "search=vendor"]);
  expect(writes).toEqual([expect.objectContaining({ documentId: "3", version: 1, evidenceOn: "2026-03-31" })]);
});

test("the create form reaches controls and pinned documents beyond the first page", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await mockPeriodPreview(page, { "41": { date: pin.evidenceOn, kind: "evidence_dated" }, "46": { date: "2026-08-14", kind: "evidence_dated" }, "47": { date: "2026-09-01", kind: "evidence_dated" } });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  const older = { ...control, id: "3", title: "Vendor risk review" };
  const newerDoc = documentVersionCandidate({
    controlId: older.id,
    controlTitle: older.title,
    controlRevision: 1,
    pinId: "47",
    documentId: "4",
    documentTitle: "Vendor contract register",
    version: 1,
    fileName: "vendor-contracts.pdf",
    evidenceOn: "2026-09-01",
    pinnedAt: "2026-09-02T09:00:00Z",
  });
  const olderDoc = documentVersionCandidate({
    controlId: older.id,
    controlTitle: older.title,
    controlRevision: 1,
    pinId: "46",
    documentId: "3",
    documentTitle: "Vendor security policy",
    version: 1,
    fileName: "vendor-security.pdf",
    evidenceOn: "2026-08-14",
    pinnedAt: "2026-08-15T09:00:00Z",
  });
  const cursors: Array<string | null> = [];
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    cursors.push(afterKey);
    return route.fulfill({
      json: afterKey === newerDoc.key
        ? { access: operator, items: [olderDoc], nextCursor: null }
        : {
          access: operator,
          items: [newerDoc],
          nextCursor: { sortAt: newerDoc.sortAt, kind: newerDoc.detail.kind, key: newerDoc.key },
        },
    });
  });
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }));

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill(engagement.periodUntil);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  await chooseEvidenceTypes(page, ["Document version"], form);
  await form.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(form.getByRole("button", { name: "Load more evidence records", exact: true })).toHaveCount(0);
  await form.getByRole("checkbox", { name: olderDoc.title, exact: true }).check();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");
  await showTrayItems(form);
  await expect(form.getByLabel("Selected items", { exact: true })).toContainText(olderDoc.title);
  expect(cursors).toContain(newerDoc.key);
});

test("the operator adds a policy and a document to a released engagement, and both read as pinned", { tag: "@narrow" }, async ({ page }) => {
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
  if (page.viewportSize()!.width >= 1024) {
    await page.getByRole("navigation", { name: "Audit engagement sections", exact: true })
      .getByRole("link", { name: "Policies & scope", exact: true })
      .click();
  } else {
    await chooseSectionPicker(page, "Audit engagement sections", "Policies & scope");
  }
  await expect(page.getByRole("list", { name: "Pinned policy versions" })).toContainText(changePolicy.title);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

const olderPolicy = { ...changePolicy, id: "5", title: "Vendor management", lastPublishedAt: "2026-01-15T09:00:00Z" };
const otherPin: components["schemas"]["DocumentPin"] = {
  ...pin, id: "44", documentId: "9", documentTitle: "Firewall rule review", fileName: "firewall-q3.pdf", evidenceOn: "2026-08-14",
  pinnedAt: "2026-08-15T09:00:00Z", latestVersion: 1, newerVersionExists: false,
};

function pinToCandidate(entry: components["schemas"]["DocumentPin"]) {
  return documentVersionCandidate({
    controlId: entry.controlId,
    controlTitle: control.title,
    controlRevision: entry.controlRevision,
    pinId: entry.id,
    documentId: entry.documentId,
    documentTitle: entry.documentTitle,
    version: entry.version,
    fileName: entry.fileName,
    evidenceOn: entry.evidenceOn,
    pinnedAt: entry.pinnedAt,
    newerVersionExists: entry.newerVersionExists,
    ...(entry.uploadedThrough ? { uploadedThrough: entry.uploadedThrough } : {}),
  });
}

/** An operator on `current`, whose detail adds `detail()` to what it holds; the picker offers `pins` and `policies`. */
async function mockEngagementForEvidence(
  page: Page,
  current: Record<string, unknown>,
  detail: () => Record<string, unknown> = () => ({}),
  pins: components["schemas"]["DocumentPin"][] = [pin],
  policies: (typeof changePolicy)[] = [changePolicy],
) {
  await mockSession(page, operator);
  await mockPeriodPreview(page, {
    ...Object.fromEntries(pins.map((entry) => [entry.id, { date: entry.evidenceOn, kind: "evidence_dated" }])),
    ...Object.fromEntries(policies.map((entry) => [entry.id, { date: "2026-08-01", kind: "in_force" }])),
    [olderPolicy.id]: { date: "2026-08-01", kind: "in_force" },
  });
  await routeEvidenceCandidates(page, operator, [
    ...pins.map(pinToCandidate),
    ...policies.map(policyCandidate),
  ]);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [current], nextAfter: null } }));
  await page.route(`**/api/audit-engagements/${String(current.id)}`, (route) =>
    route.fulfill({ json: { access: operator, engagement: current, selections: [], ...detail() } }));
  await page.route(`**/api/audit-engagements/${String(current.id)}/feedback*`, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
}

/** Opens the Add evidence drawer and returns checkbox helpers for rows in the unified picker. */
async function browseDocuments(page: Page) {
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const pickerTable = drawer.getByRole("table", { name: "Evidence records", exact: true });
  await expect(pickerTable).toBeVisible();
  return {
    drawer,
    pickerTable,
    row: (title: string) => pickerTable.getByRole("checkbox", { name: title, exact: true }),
  };
}

test("on a point-in-time engagement the drawer offers a document dated before the as-of date", async ({ page }) => {
  const pointInTime = { ...engagement, assuranceType: "soc2_type1", asOfOn: "2026-10-01", periodFrom: "2026-10-01", periodUntil: "2026-10-02" };
  const previews: Array<Record<string, unknown>> = [];
  await mockEngagementForEvidence(page, pointInTime);
  await mockPeriodPreview(page, { [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" }, [changePolicy.id]: { date: "2026-03-01", kind: "in_force" } }, previews);
  const writes: components["schemas"]["AddEngagementEvidence"][] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: pointInTime });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const { drawer, row } = await browseDocuments(page);
  // The evidence date is before the as-of date, so the server judges it in force on the engagement's day.
  await expect(row(pin.documentTitle)).toBeEnabled();
  await row(pin.documentTitle).check();
  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(previews.length).toBeGreaterThan(0);
  for (const body of previews) expect(body).toMatchObject({ asOfOn: pointInTime.asOfOn });
  expect(previews.filter((body) => "periodFrom" in body)).toEqual([]);
  expect(writes.map((body) => body.documentVersionSelections)).toEqual([[{ controlId: control.id, pinId: pin.id }]]);
});

test("the drawer reads only policies, every page of them, shows the read in progress and retries a failed one", async ({ page }) => {
  await mockEngagementForEvidence(page, engagement);
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  const candidateReads: Array<string | null> = [];
  const firstPolicy = policyCandidate(changePolicy);
  const secondPolicy = policyCandidate(olderPolicy);
  await page.route("**/api/audit-engagements/evidence-candidates*", async (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    candidateReads.push(afterKey);
    if (candidateReads.length === 1) {
      await held;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    return route.fulfill({
      json: afterKey === null
        ? {
          access: operator,
          items: [firstPolicy],
          nextCursor: { sortAt: firstPolicy.sortAt, kind: firstPolicy.detail.kind, key: firstPolicy.key },
        }
        : { access: operator, items: [secondPolicy], nextCursor: null },
    });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const addEvidence = page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true });
  await expect(addEvidence).toBeVisible();
  const otherReads: string[] = [];
  page.on("request", (request) => {
    if (/^\/api\/(?:framework-packs|program\/scope)/.test(new URL(request.url()).pathname)) otherReads.push(request.url());
  });
  await addEvidence.click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect(drawer.getByRole("status", { name: "Loading evidence records", exact: true })).toBeVisible();
  release();
  await expect(drawer.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(drawer.getByRole("checkbox", { name: changePolicy.title, exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(drawer.getByRole("checkbox", { name: olderPolicy.title, exact: true })).toBeVisible();
  expect(candidateReads).toEqual([null, null, changePolicy.id]);
  expect(otherReads).toEqual([]);
});

test("a drawer reopened over a cached first page of policies still reads every older page", async ({ page }) => {
  await mockEngagementForEvidence(page, engagement);
  const reads: Array<string | null> = [];
  let reopened = false;
  let releaseRefresh = () => {};
  const refresh = new Promise<void>((resolve) => { releaseRefresh = resolve; });
  const firstPolicy = policyCandidate(changePolicy);
  const secondPolicy = policyCandidate(olderPolicy);
  await page.route("**/api/audit-engagements/evidence-candidates*", async (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    reads.push(afterKey);
    if (afterKey === null) {
      if (reopened) await refresh;
      return route.fulfill({
        json: {
          access: operator,
          items: [firstPolicy],
          nextCursor: { sortAt: firstPolicy.sortAt, kind: firstPolicy.detail.kind, key: firstPolicy.key },
        },
      });
    }
    return route.fulfill({ json: { access: operator, items: [secondPolicy], nextCursor: null } });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const addEvidence = page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true });
  await addEvidence.click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect(drawer.getByRole("checkbox", { name: changePolicy.title, exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(drawer.getByRole("checkbox", { name: olderPolicy.title, exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  reopened = true;
  await addEvidence.click();
  releaseRefresh();
  await expect(drawer.getByRole("checkbox", { name: changePolicy.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: olderPolicy.title, exact: true })).toBeVisible();
  await expect.poll(() => reads.filter((cursor) => cursor === changePolicy.id).length).toBeGreaterThanOrEqual(2);
});

test("an older page of policies that fails to load is read again by Retry", async ({ page }) => {
  await mockEngagementForEvidence(page, engagement);
  const reads: Array<string | null> = [];
  let healthy = false;
  const firstPolicy = policyCandidate(changePolicy);
  const secondPolicy = policyCandidate(olderPolicy);
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    reads.push(afterKey);
    if (afterKey === null) {
      return route.fulfill({
        json: {
          access: operator,
          items: [firstPolicy],
          nextCursor: { sortAt: firstPolicy.sortAt, kind: firstPolicy.detail.kind, key: firstPolicy.key },
        },
      });
    }
    return healthy
      ? route.fulfill({ json: { access: operator, items: [secondPolicy], nextCursor: null } })
      : route.fulfill({ status: 500, json: { error: "internal" } });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await drawer.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  const retry = drawer.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  healthy = true;
  await retry.click();
  await expect(retry).toHaveCount(0);
  await expect(drawer.getByRole("checkbox", { name: olderPolicy.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: changePolicy.title, exact: true })).toBeVisible();
  expect(reads).toEqual([null, changePolicy.id, changePolicy.id]);
});

test("policies the workspace no longer answers for are not offered a Retry that cannot work", async ({ page }) => {
  await mockEngagementForEvidence(page, engagement);
  const firstPolicy = policyCandidate(changePolicy);
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    return afterKey === null
      ? route.fulfill({
        json: {
          access: operator,
          items: [firstPolicy],
          nextCursor: { sortAt: firstPolicy.sortAt, kind: firstPolicy.detail.kind, key: firstPolicy.key },
        },
      })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await drawer.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: changePolicy.title, exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("checkbox", { name: olderPolicy.title, exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
});

test("a version the engagement holds cannot be chosen again, and adding what it already held is not reported as added", async ({ page }) => {
  await mockEngagementForEvidence(page, engagement, () => ({ documentVersions: [selected] }), [pin, otherPin]);
  await mockPeriodPreview(page, {
    [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" },
    [otherPin.id]: { date: otherPin.evidenceOn, kind: "evidence_dated" },
    [changePolicy.id]: { date: "2026-03-01", kind: "in_force" },
  });
  let answer = 200;
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => route.fulfill({ status: answer, json: engagement }));

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const toasts: string[] = [];
  for (const status of [200, 201]) {
    answer = status;
    const { drawer, row } = await browseDocuments(page);
    await expect(row(pin.documentTitle)).toBeDisabled();
    await row(otherPin.documentTitle).check();
    await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
    await expect(drawer).toHaveCount(0);
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
    // The card's dismiss button is on screen before its text is, so read the text until it is there.
    let text = "";
    await expect.poll(async () => (text = (await notifications(page).innerText()).trim())).not.toBe("");
    toasts.push(text);
    await dismissToasts(page);
  }
  expect(toasts[0]).not.toBe(toasts[1]);
});

test("the limit counts each held policy once and the vendors the engagement holds", async ({ page }) => {
  // 48 vendors and one policy with two revisions in force: 49 of the 50 records.
  const vendorIds = Array.from({ length: 48 }, (_, index) => String(101 + index));
  const revisions = [1, 2].map((revision) => ({
    policyId: changePolicy.id, revision, title: changePolicy.title, effectiveFrom: revision === 1 ? "2026-01-01" : "2026-03-01",
  }));
  await mockEngagementForEvidence(page, engagement, () => ({ vendorIds, policies: revisions }), [pin], [changePolicy, olderPolicy]);
  await mockPeriodPreview(page, {
    [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" },
    [changePolicy.id]: { date: "2026-03-01", kind: "in_force" },
    [olderPolicy.id]: { date: "2026-03-01", kind: "in_force" },
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const { drawer, row } = await browseDocuments(page);
  const selectedItems = drawer.getByLabel("Selected items", { exact: true });
  await expect(trayCount(drawer)).toHaveText("0 of 1 selected");
  await expect(selectedItems).toContainText("49 already in this engagement");
  await expect(row(pin.documentTitle)).toBeEnabled();
  await row(olderPolicy.title).check();
  await expect(trayCount(drawer)).toHaveText("1 of 1 selected");
  await expect(selectedItems).toContainText("49 already in this engagement");
  // The policy is the 50th record: no document fits beside it.
  await expect(row(pin.documentTitle)).toBeDisabled();
});

test("Add evidence on a full engagement with 50 held records shows the full state and offers nothing to pick", async ({ page }) => {
  const vendorIds = Array.from({ length: 50 }, (_, index) => String(101 + index));
  let candidateReads = 0;
  await mockEngagementForEvidence(page, engagement, () => ({ vendorIds }), [pin], [changePolicy]);
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    candidateReads += 1;
    return route.fallback();
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect(drawer.getByRole("heading", { name: "This engagement already holds 50 records", exact: true })).toBeVisible();
  await expect(drawer.getByText("An engagement can hold at most 50 records.", { exact: true })).toBeVisible();
  await expect(drawer.getByText("This engagement already holds 50 records, the most it can hold.", { exact: true })).toBeVisible();
  await expect(drawer.getByRole("table", { name: "Evidence records", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("checkbox")).toHaveCount(0);
  await expect(drawer.getByLabel("Selected items", { exact: true })).toHaveCount(0);
  await expect(drawer).not.toContainText("Remove an item to add another");
  await expect(drawer).not.toContainText("Choose at least one record to add.");
  await expect(drawer.getByRole("button", { name: "Add evidence", exact: true })).toBeDisabled();
  expect(candidateReads).toBe(0);
});

test("adding evidence to an engagement that is gone closes the drawer and reads the engagement again", async ({ page }) => {
  let gone = false;
  let detailReads = 0;
  await mockEngagementForEvidence(page, engagement);
  await page.route("**/api/audit-engagements/audit-1", (route) => {
    detailReads += 1;
    return gone
      ? route.fulfill({ status: 404, json: { error: "not_found" } })
      : route.fulfill({ json: { access: operator, engagement, selections: [] } });
  });
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    gone = true;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await drawer.getByRole("checkbox", { name: changePolicy.title, exact: true }).check();
  const readsBefore = detailReads;
  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect.poll(() => detailReads).toBeGreaterThan(readsBefore);
  await expect(page.getByRole("region", { name: /^Selected evidence/ })).toHaveCount(0);
});

test("Add evidence uses the unified record picker with type filter, held-item protection, refusal markers and token tray", { tag: "@matrix" }, async ({ page }) => {
  const heldPolicy = { policyId: changePolicy.id, revision: 2, title: changePolicy.title, effectiveFrom: "2026-03-01" };
  const heldRisk = {
    id: "19",
    title: "Held legacy access risk",
    riskStatement: "Legacy accounts lack automated deprovisioning.",
    revision: 1,
    ownerMemberId: operator.memberId,
    owner: { id: operator.memberId, displayName: "Priya Shah" },
    likelihood: "high",
    impact: "high",
    treatment: { strategy: "mitigate", rationale: "Migrate accounts onto central SSO." },
    acceptance: null,
    ownerAcceptance: null,
  } satisfies components["schemas"]["SelectedRisk"];
  const siblingHeldPin = documentVersionCandidate({
    controlId: "13",
    controlTitle: "Privileged access control",
    controlRevision: 1,
    pinId: "49",
    documentId: pin.documentId,
    documentTitle: "Access review register (sibling control)",
    version: pin.version,
    fileName: pin.fileName,
    evidenceOn: pin.evidenceOn,
    pinnedAt: "2026-10-02T09:00:00Z",
  });
  const refusedDoc = documentVersionCandidate({
    controlId: control.id,
    controlTitle: control.title,
    controlRevision: 2,
    pinId: "55",
    documentId: "15",
    documentTitle: "Out-of-period access review",
    version: 1,
    fileName: "late-access-review.pdf",
    evidenceOn: "2026-09-20",
    pinnedAt: "2026-09-21T09:00:00Z",
  });
  const addableRisk = riskCandidate({ id: "21", title: "Third-party key compromise", revisedAt: "2026-09-20T10:00:00Z" });
  const heldRiskCandidate = riskCandidate({ id: heldRisk.id, title: heldRisk.title, revisedAt: "2026-09-19T10:00:00Z" });
  const addableAudit = internalAuditCandidate({ id: "61", title: "Q3 internal access audit", revisedAt: "2026-09-22T10:00:00Z" });

  await mockSession(page, operator);
  await routeAssuranceChoices(page, operator);
  await mockPeriodPreview(page, {
    [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" },
    "49": { date: pin.evidenceOn, kind: "evidence_dated" },
    [otherPin.id]: { date: otherPin.evidenceOn, kind: "evidence_dated" },
    "55": { date: "2026-09-20", kind: "evidence_dated" },
    [changePolicy.id]: { date: "2026-03-01", kind: "in_force" },
    [olderPolicy.id]: { date: "2026-08-01", kind: "in_force" },
  });
  await routeEvidenceCandidates(page, operator, [
    policyCandidate(changePolicy),
    policyCandidate(olderPolicy),
    pinToCandidate(pin),
    siblingHeldPin,
    pinToCandidate(otherPin),
    refusedDoc,
    heldRiskCandidate,
    addableRisk,
    addableAudit,
  ]);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: {
      access: operator,
      engagement,
      selections: [],
      policies: [heldPolicy],
      documentVersions: [selected],
      risks: [heldRisk],
    },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));

  const writes: components["schemas"]["AddEngagementEvidence"][] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    const body = route.request().postDataJSON() as components["schemas"]["AddEngagementEvidence"];
    writes.push(body);
    const refused: Array<Record<string, unknown>> = [];
    if (body.documentVersionSelections?.some((entry) => entry.pinId === "55")) {
      refused.push({
        record: { kind: "document_version", controlId: control.id, pinId: "55" },
        status: "outside_period",
        governingDate: "2026-10-15",
        governingDateKind: "evidence_dated",
      });
    }
    if (body.policyIds?.includes(olderPolicy.id)) {
      refused.push({
        record: { kind: "policy", policyId: olderPolicy.id },
        status: "unavailable",
      });
    }
    if (refused.length > 0) {
      return route.fulfill({
        status: 409,
        json: {
          error: "selection_unavailable",
          refused,
        },
      });
    }
    return route.fulfill({ status: 201, json: engagement });
  });

  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const pickerTable = drawer.getByRole("table", { name: "Evidence records", exact: true });
  await expect(pickerTable).toBeVisible();

  // Legacy per-kind controls are gone.
  await expect(drawer.getByRole("button", { name: "Browse documents" })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Browse governance records" })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: /Load older/ })).toHaveCount(0);

  // Add evidence uses Status for its second column.
  const headers = (await pickerTable.getByRole("columnheader").allInnerTexts()).map((text) => text.trim());
  const isNarrow = page.viewportSize()!.width < 640;
  expect(headers).toEqual(isNarrow ? ["Record"] : ["Record", "Status", "Date"]);
  const search = drawer.getByRole("searchbox", { name: "Search evidence", exact: true });
  await expect(search).toHaveAccessibleDescription(/Matches title/);
  const tray = drawer.getByLabel("Selected items", { exact: true });
  await expect(trayCount(drawer)).toHaveText("0 of 47 selected");
  await expect(tray).toContainText("3 already in this engagement");

  // Already-held policy, risk, direct document pin, and sibling pin to the same (documentId, version)
  // are all disabled and display why visibly in the row without hovering.
  for (const heldTitle of [changePolicy.title, heldRisk.title, pin.documentTitle, siblingHeldPin.title]) {
    const heldRow = pickerTable.getByRole("row").filter({
      has: page.getByRole("checkbox", { name: heldTitle, exact: true }),
    });
    await expect(heldRow.getByRole("checkbox", { name: heldTitle, exact: true })).toBeDisabled();
    await expect(heldRow.getByText(/Already in this engagement\./)).toBeVisible();
  }

  // Records that preview in period and are refused with 409 on submit (outside period and unavailable)
  // update both the Evidence records table rows and the selection tray.
  await chooseEvidenceTypes(page, ["Document version"], drawer);
  const refusedTableRow = pickerTable.getByRole("row").filter({
    has: page.getByRole("checkbox", { name: refusedDoc.title, exact: true }),
  });
  await expect(refusedTableRow).toContainText("Evidence dated 20 Sep 2026 · in period");
  await expect(refusedTableRow).not.toContainText("Refused on submit");
  await refusedTableRow.getByRole("checkbox", { name: refusedDoc.title, exact: true }).check();

  await chooseEvidenceTypes(page, ["Policy"], drawer);
  const refusedPolicyRow = pickerTable.getByRole("row").filter({
    has: page.getByRole("checkbox", { name: olderPolicy.title, exact: true }),
  });
  await expect(refusedPolicyRow).toContainText("In force from 1 Aug 2026 · in period");
  await expect(refusedPolicyRow).not.toContainText("Refused on submit");
  await refusedPolicyRow.getByRole("checkbox", { name: olderPolicy.title, exact: true }).check();

  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  const refusalBanner = drawer.getByRole("alert").filter({ hasText: "2 selected records cannot be included." });
  await expect(refusalBanner).toBeVisible();
  await expect(refusedPolicyRow).toContainText("Not available");
  await expect(refusedPolicyRow).toContainText("Refused on submit");
  await expect(drawer.locator("[data-refused-row]")).toHaveCount(2);
  await drawer.getByRole("button", { name: "Go to first refused row", exact: true }).click();
  await expect(drawer.locator("[data-refused-row]").first()).toBeFocused();
  await expect(drawer.locator("[data-refused-row]").first()).toContainText("Refused on submit");

  await chooseEvidenceTypes(page, ["Document version"], drawer);
  await expect(refusedTableRow).toContainText("Evidence dated 15 Oct 2026 · outside period");
  await expect(refusedTableRow).toContainText("Refused on submit");

  // Remove both refused records from the tray, then select a valid document version, risk, and internal audit.
  await tray.getByRole("button", { name: new RegExp(olderPolicy.title) }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "1 selected record cannot be included." })).toBeVisible();
  await expect(drawer.locator("[data-refused-row]")).toHaveCount(1);
  await tray.getByRole("button", { name: new RegExp(refusedDoc.title) }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: "cannot be included." })).toHaveCount(0);
  await expect(refusedTableRow).not.toContainText("Refused on submit");

  await pickerTable.getByRole("checkbox", { name: otherPin.documentTitle, exact: true }).check();
  await chooseEvidenceTypes(page, ["Risk"], drawer);
  await pickerTable.getByRole("checkbox", { name: addableRisk.title, exact: true }).check();
  await chooseEvidenceTypes(page, ["Internal audit"], drawer);
  await search.fill("Q3 internal");
  await search.press("Enter");
  await pickerTable.getByRole("checkbox", { name: addableAudit.title, exact: true }).check();

  await expect(trayCount(drawer)).toHaveText("3 of 47 selected");
  await expect(tray).toContainText("3 already in this engagement");
  await showTrayItems(drawer);
  await expect(tray).toContainText(otherPin.documentTitle);
  await expect(tray).toContainText(addableRisk.title);
  await expect(tray).toContainText(addableAudit.title);

  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    policyIds: [],
    riskIds: [addableRisk.key],
    internalAuditIds: [addableAudit.key],
    documentVersionSelections: [{ controlId: control.id, pinId: otherPin.id }],
  });
});
