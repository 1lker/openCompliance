import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { mockPeriodPreview } from "./periodPreviewMock";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { releasedTeam } from "./support/auditTeam";
import { changePolicy, chooseAuditType, routeAssuranceChoices } from "./support/engagementAssurance";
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

test("a control keeps its pinned version, notes the newer one and pins an exact version with its evidence date", { tag: "@matrix" }, async ({ page }) => {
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
  await page.goto("/?view=engagements&engagement=audit-1");
  await expect.poll(() => detailReads).toBeGreaterThan(0);
  await expect(page.getByText(selected.documentTitle)).toHaveCount(0);
});

test("the engagement picker names the token that uploaded a pinned version, and not a member's upload", async ({ page }) => {
  await mockSession(page, operator);
  await mockPeriodPreview(page, { "41": { date: pin.evidenceOn, kind: "evidence_dated" }, "47": { date: pin.evidenceOn, kind: "evidence_dated" } });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({
    json: { access: operator, pins: [
      { ...pin, id: "47", documentTitle: "Key rotation receipts", uploadedThrough: throughToken }, pin,
    ], nextBefore: null },
  }));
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
  const picker = form.getByRole("region", { name: "Documents", exact: true });
  await picker.getByRole("button", { name: "Browse documents" }).click();
  await picker.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: control.title }).click();
  const rows = picker.getByRole("listitem");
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

  await page.goto("/?view=engagements&engagement=audit-1");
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
  await expect(gone.getByRole("button", { name: "Copy SHA-256 hash" })).toBeVisible();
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

  await page.goto("/?view=engagements&engagement=audit-1");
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

  await page.goto("/?view=engagements&engagement=audit-1");
  const section = page.getByRole("region", { name: "Documents", exact: true });
  await section.getByRole("button", { name: "More document actions" }).click();
  await page.getByRole("menuitem", { name: "Withdraw access" }).click();
  const dialog = page.getByRole("dialog", { name: "Withdraw access?" });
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
  let controlsReads = 0;
  await page.route("**/api/controls", (route) => {
    controlsReads += 1;
    return route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } });
  });
  await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({
    json: { access: operator, pins: [pin, { ...pin, id: "44", evidenceOn: "2026-10-02", documentTitle: "October access register" }], nextBefore: null },
  }));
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
  const picker = form.getByRole("region", { name: "Documents", exact: true });
  expect(controlsReads).toBe(0);
  await picker.getByRole("button", { name: "Browse documents" }).click();
  await picker.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: control.title }).click();
  const outside = picker.getByRole("listitem").filter({ hasText: "October access register" });
  await expect(outside.getByRole("button", { name: "Select" })).toBeDisabled();
  const inside = picker.getByRole("listitem").filter({ hasText: pin.documentTitle });
  await inside.getByRole("button", { name: "Select" }).click();
  await expect(picker.getByRole("group", { name: "Selected documents" }).or(picker.getByLabel("Selected documents"))).toContainText(pin.documentTitle);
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

test("the create form reaches controls and pinned documents beyond the first page", async ({ page }) => {
  await mockSession(page, operator);
  await mockPeriodPreview(page, { "41": { date: pin.evidenceOn, kind: "evidence_dated" }, "46": { date: "2026-08-14", kind: "evidence_dated" } });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  const older = { ...control, id: "3", title: "Vendor risk review" };
  const controlReads: string[] = [];
  await page.route((url) => url.pathname === "/api/controls", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    controlReads.push(before ?? "");
    return route.fulfill({ json: before === "12"
      ? { access: operator, controls: [older], nextBefore: null }
      : { access: operator, controls: [control], nextBefore: "12" } });
  });
  const olderPin = { ...pin, id: "46", controlId: older.id, documentId: "3", documentTitle: "Vendor security policy", evidenceOn: "2026-08-14" };
  const pinReads: string[] = [];
  await page.route("**/api/controls/3/document-pins*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    pinReads.push(before ?? "");
    return route.fulfill({ json: before === "47"
      ? { access: operator, pins: [olderPin], nextBefore: null }
      : { access: operator, pins: [{ ...olderPin, id: "47", documentTitle: "Vendor contract register", evidenceOn: "2026-09-01" }], nextBefore: "47" } });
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
  const picker = form.getByRole("region", { name: "Documents", exact: true });
  await picker.getByRole("button", { name: "Browse documents" }).click();
  await picker.getByRole("button", { name: "Load older controls" }).click();
  await expect(picker.getByRole("button", { name: "Load older controls" })).toHaveCount(0);
  await picker.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: older.title }).click();
  await picker.getByRole("button", { name: "Load older documents" }).click();
  await expect(picker.getByRole("button", { name: "Load older documents" })).toHaveCount(0);
  const row = picker.getByRole("listitem").filter({ hasText: olderPin.documentTitle });
  await row.getByRole("button", { name: "Select" }).click();
  await expect(picker.getByLabel("Selected documents")).toContainText(olderPin.documentTitle);
  expect(controlReads).toEqual(["", "12"]);
  expect(pinReads).toEqual(["", "47"]);
});

test("the operator adds a policy and a document to a released engagement, and both read as pinned", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await routeAssuranceChoices(page, operator);
  await mockPeriodPreview(page, { [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" } });
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({
    json: { access: operator, pins: [pin], nextBefore: null },
  }));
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

  await page.goto("/?view=engagements&engagement=audit-1");
  // Adding evidence is the action of the Selected evidence section, not of the engagement's header.
  const addEvidence = page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true });
  await expect(addEvidence).toBeVisible();
  await addEvidence.click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const submit = drawer.getByRole("button", { name: "Add evidence", exact: true });
  // Nothing chosen, nothing to add.
  await expect(submit).toHaveAttribute("aria-disabled", "true");
  await drawer.getByRole("combobox", { name: /^Policies/ }).click();
  await page.getByRole("option", { name: changePolicy.title }).click();
  await page.keyboard.press("Escape");
  const picker = drawer.getByRole("region", { name: "Documents", exact: true });
  await picker.getByRole("button", { name: "Browse documents" }).click();
  await picker.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: control.title }).click();
  await picker.getByRole("listitem").filter({ hasText: pin.documentTitle }).getByRole("button", { name: "Select" }).click();
  await submit.click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, policyIds: [changePolicy.id],
    documentVersionSelections: [{ controlId: control.id, pinId: pin.id }],
  }]);
  await expect(page.getByRole("list", { name: "Pinned policy versions" })).toContainText(changePolicy.title);
  await expect(page.getByRole("region", { name: "Documents", exact: true }).getByRole("listitem").filter({ hasText: pin.documentTitle })
    .getByRole("link", { name: "Download version 1" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

const olderPolicy = { ...changePolicy, id: "5", title: "Vendor management" };
const otherPin: components["schemas"]["DocumentPin"] = {
  ...pin, id: "44", documentId: "9", documentTitle: "Firewall rule review", fileName: "firewall-q3.pdf", evidenceOn: "2026-08-14",
  latestVersion: 1, newerVersionExists: false,
};

/** An operator on `current`, whose detail adds `detail()` to what it holds; the control holds `pins`. */
async function mockEngagementForEvidence(
  page: Page, current: Record<string, unknown>, detail: () => Record<string, unknown> = () => ({}),
  pins: components["schemas"]["DocumentPin"][] = [pin],
) {
  await mockSession(page, operator);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({ json: { access: operator, pins, nextBefore: null } }));
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [current], nextAfter: null } }));
  await page.route(`**/api/audit-engagements/${String(current.id)}`, (route) =>
    route.fulfill({ json: { access: operator, engagement: current, selections: [], ...detail() } }));
  await page.route(`**/api/audit-engagements/${String(current.id)}/feedback*`, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
}

/** Answers the policy register: the newest page, then the older ones. */
async function routePolicies(page: Page, pages: (typeof changePolicy)[][]) {
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const index = before === null ? 0 : pages.findIndex((items) => items[0] && BigInt(items[0].id) < BigInt(before));
    const items = pages[index] ?? [];
    return route.fulfill({ json: { access: operator, policies: items, nextBefore: index < pages.length - 1 ? items.at(-1)!.id : null } });
  });
}

/** Opens the drawer and lists the documents pinned to the control. */
async function browseDocuments(page: Page) {
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const picker = drawer.getByRole("region", { name: "Documents", exact: true });
  await picker.getByRole("button", { name: "Browse documents" }).click();
  await picker.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: control.title }).click();
  return { drawer, picker, row: (title: string) => picker.getByRole("listitem").filter({ hasText: title }).getByRole("button") };
}

test("on a point-in-time engagement the drawer offers a document dated before the as-of date", { tag: "@matrix" }, async ({ page }) => {
  const pointInTime = { ...engagement, assuranceType: "soc2_type1", asOfOn: "2026-10-01", periodFrom: "2026-10-01", periodUntil: "2026-10-02" };
  const previews: Array<Record<string, unknown>> = [];
  await mockPeriodPreview(page, { [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" } }, previews);
  await mockEngagementForEvidence(page, pointInTime);
  await routePolicies(page, [[changePolicy]]);
  const writes: components["schemas"]["AddEngagementEvidence"][] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: pointInTime });
  });

  await page.goto("/?view=engagements&engagement=audit-1");
  const { drawer, row } = await browseDocuments(page);
  // The evidence date is before the as-of date, so the server judges it in force on the engagement's day.
  await expect(row(pin.documentTitle)).toBeEnabled();
  await row(pin.documentTitle).click();
  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(previews.length).toBeGreaterThan(0);
  for (const body of previews) expect(body).toMatchObject({ asOfOn: pointInTime.asOfOn });
  expect(previews.filter((body) => "periodFrom" in body)).toEqual([]);
  expect(writes.map((body) => body.documentVersionSelections)).toEqual([[{ controlId: control.id, pinId: pin.id }]]);
});

test("the drawer reads only policies, every page of them, shows the read in progress and retries a failed one", { tag: "@matrix" }, async ({ page }) => {
  await mockEngagementForEvidence(page, engagement);
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  const policyReads: string[] = [];
  await page.route(/\/api\/program\/policies(?:\?|$)/, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    policyReads.push(before ?? "");
    if (policyReads.length === 1) {
      await held;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    return route.fulfill({
      json: before === null
        ? { access: operator, policies: [changePolicy], nextBefore: changePolicy.id }
        : { access: operator, policies: [olderPolicy], nextBefore: null },
    });
  });

  await page.goto("/?view=engagements&engagement=audit-1");
  const addEvidence = page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true });
  await expect(addEvidence).toBeVisible();
  const otherReads: string[] = [];
  page.on("request", (request) => {
    if (/^\/api\/(?:framework-packs|program\/scope)/.test(new URL(request.url()).pathname)) otherReads.push(request.url());
  });
  await addEvidence.click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const policies = drawer.getByRole("combobox", { name: /^Policies/ });
  await expect(policies).toHaveAttribute("aria-busy", "true");
  release();
  await expect(drawer.getByRole("button", { name: "Retry" })).toBeVisible();
  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(drawer.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(policies).not.toHaveAttribute("aria-busy", "true");
  await policies.click();
  // The older page is read without asking.
  await expect(page.getByRole("option", { name: olderPolicy.title })).toBeVisible();
  await expect(page.getByRole("option", { name: changePolicy.title })).toBeVisible();
  expect(policyReads).toEqual(["", "", changePolicy.id]);
  expect(otherReads).toEqual([]);
});

test("a drawer reopened over a cached first page of policies still reads every older page", async ({ page }) => {
  await mockEngagementForEvidence(page, engagement);
  const reads: string[] = [];
  let reopened = false;
  let releaseRefresh = () => {};
  const refresh = new Promise<void>((resolve) => { releaseRefresh = resolve; });
  await page.route(/\/api\/program\/policies(?:\?|$)/, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before ?? "");
    if (before === null) {
      // Once the first page is cached, opening the drawer reads it again, and that read is slow.
      if (reopened) await refresh;
      return route.fulfill({ json: { access: operator, policies: [changePolicy], nextBefore: changePolicy.id } });
    }
    // The drawer is closed while the first read of the older page is still waiting.
    if (!reopened) return;
    return route.fulfill({ json: { access: operator, policies: [olderPolicy], nextBefore: null } });
  });

  await page.goto("/?view=engagements&engagement=audit-1");
  const addEvidence = page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true });
  await addEvidence.click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect.poll(() => reads).toEqual(["", changePolicy.id]);
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  reopened = true;
  await addEvidence.click();
  await expect.poll(() => reads).toEqual(["", changePolicy.id, ""]);
  releaseRefresh();
  const policies = drawer.getByRole("combobox", { name: /^Policies/ });
  await expect(policies).not.toHaveAttribute("aria-busy", "true");
  await policies.click();
  await expect(page.getByRole("option", { name: olderPolicy.title })).toBeVisible();
  await expect(page.getByRole("option", { name: changePolicy.title })).toBeVisible();
  expect(reads).toEqual(["", changePolicy.id, "", changePolicy.id]);
});

test("an older page of policies that fails to load is read again by Retry", async ({ page }) => {
  await mockEngagementForEvidence(page, engagement);
  const reads: string[] = [];
  let healthy = false;
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before ?? "");
    if (before === null) {
      return route.fulfill({ json: { access: operator, policies: [changePolicy], nextBefore: changePolicy.id } });
    }
    return healthy
      ? route.fulfill({ json: { access: operator, policies: [olderPolicy], nextBefore: null } })
      : route.fulfill({ status: 500, json: { error: "internal" } });
  });

  await page.goto("/?view=engagements&engagement=audit-1");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const retry = drawer.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  healthy = true;
  await retry.click();
  await expect(retry).toHaveCount(0);
  const policies = drawer.getByRole("combobox", { name: /^Policies/ });
  await expect(policies).not.toHaveAttribute("aria-busy", "true");
  await policies.click();
  await expect(page.getByRole("option", { name: olderPolicy.title })).toBeVisible();
  await expect(page.getByRole("option", { name: changePolicy.title })).toBeVisible();
  expect(reads).toEqual(["", changePolicy.id, changePolicy.id]);
});

test("policies the workspace no longer answers for are not offered a Retry that cannot work", async ({ page }) => {
  await mockEngagementForEvidence(page, engagement);
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return before === null
      ? route.fulfill({ json: { access: operator, policies: [changePolicy], nextBefore: changePolicy.id } })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=engagements&engagement=audit-1");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Retry" })).toHaveCount(0);
});

test("a version the engagement holds cannot be chosen again, and adding what it already held is not reported as added", { tag: "@matrix" }, async ({ page }) => {
  await mockPeriodPreview(page, {
    [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" }, [otherPin.id]: { date: otherPin.evidenceOn, kind: "evidence_dated" },
  });
  await mockEngagementForEvidence(page, engagement, () => ({ documentVersions: [selected] }), [pin, otherPin]);
  await routePolicies(page, [[changePolicy]]);
  let answer = 200;
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => route.fulfill({ status: answer, json: engagement }));

  await page.goto("/?view=engagements&engagement=audit-1");
  const toasts: string[] = [];
  for (const status of [200, 201]) {
    answer = status;
    const { drawer, row } = await browseDocuments(page);
    await expect(row(pin.documentTitle)).toBeDisabled();
    await row(otherPin.documentTitle).click();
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

test("the limit counts each held policy once and the vendors the engagement holds", { tag: "@matrix" }, async ({ page }) => {
  await mockPeriodPreview(page, { [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" } });
  // 48 vendors and one policy with two revisions in force: 49 of the 50 records.
  const vendorIds = Array.from({ length: 48 }, (_, index) => String(101 + index));
  const revisions = [1, 2].map((revision) => ({
    policyId: changePolicy.id, revision, title: changePolicy.title, effectiveFrom: revision === 1 ? "2026-01-01" : "2026-03-01",
  }));
  await mockEngagementForEvidence(page, engagement, () => ({ vendorIds, policies: revisions }));
  await routePolicies(page, [[changePolicy, olderPolicy]]);

  await page.goto("/?view=engagements&engagement=audit-1");
  const { drawer, row } = await browseDocuments(page);
  await expect(row(pin.documentTitle)).toBeEnabled();
  await drawer.getByRole("combobox", { name: /^Policies/ }).click();
  await page.getByRole("option", { name: olderPolicy.title }).click();
  await page.keyboard.press("Escape");
  // The policy is the 50th record: no document fits beside it.
  await expect(row(pin.documentTitle)).toBeDisabled();
});

test("adding evidence to an engagement that is gone closes the drawer and reads the engagement again", { tag: "@matrix" }, async ({ page }) => {
  let gone = false;
  let detailReads = 0;
  await mockEngagementForEvidence(page, engagement);
  await page.route("**/api/audit-engagements/audit-1", (route) => {
    detailReads += 1;
    return gone
      ? route.fulfill({ status: 404, json: { error: "not_found" } })
      : route.fulfill({ json: { access: operator, engagement, selections: [] } });
  });
  await routePolicies(page, [[changePolicy]]);
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    gone = true;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=engagements&engagement=audit-1");
  await page.getByRole("region", { name: /^Selected evidence/ }).getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  await drawer.getByRole("combobox", { name: /^Policies/ }).click();
  await page.getByRole("option", { name: changePolicy.title }).click();
  await page.keyboard.press("Escape");
  const readsBefore = detailReads;
  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect.poll(() => detailReads).toBeGreaterThan(readsBefore);
  await expect(page.getByRole("region", { name: /^Selected evidence/ })).toHaveCount(0);
});
